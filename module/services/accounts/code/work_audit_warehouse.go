package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"accounts/pkg/infra"
	"accounts/pkg/meshtransport"

	"github.com/codefly-dev/authority/libraries/authority-client/go/host"
	"github.com/codefly-dev/core/callertoken"
	codefly "github.com/codefly-dev/sdk-go"
	wh "github.com/codefly-dev/service-warehouse/gen/codefly/warehouse/v0"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

func connectAuditWarehouse(ctx context.Context, store *infra.PostgresStore) (func(), *infra.WarehouseAuditWriter, *infra.WarehouseAuditReader, error) {
	source := codefly.For(ctx)
	dataset, err := source.WorkspaceValue("audit-warehouse", "dataset")
	dataset = strings.TrimSpace(dataset)
	if err != nil || dataset == "" {
		return nil, nil, nil, errors.New("warehouse audit requires audit-warehouse/dataset")
	}
	probe, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	protected, err := meshtransport.Protected(source)
	if err != nil {
		return nil, nil, nil, err
	}
	dial := func(kind string) (*grpc.ClientConn, error) {
		address, err := source.WorkspaceValue("audit-warehouse", kind+"-endpoint")
		address = strings.TrimSpace(address)
		if err != nil || address == "" {
			return nil, fmt.Errorf("warehouse audit requires audit-warehouse/%s-endpoint", kind)
		}
		hostname, _, err := net.SplitHostPort(address)
		if err != nil || hostname == "" {
			return nil, fmt.Errorf("audit-warehouse/%s-endpoint must be host:port", kind)
		}
		token, err := source.WorkspaceSecret("audit-warehouse", kind+"-token")
		if err != nil || token == "" {
			return nil, fmt.Errorf("warehouse audit requires audit-warehouse/%s-token", kind)
		}
		transport := credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})
		if net.ParseIP(hostname).IsLoopback() || hostname == "localhost" || protected && meshtransport.ClusterServiceHost(hostname) {
			transport = insecure.NewCredentials()
		}
		opts := append(host.DialOptions(transport), callertoken.DialOption(token))
		return grpc.NewClient(address, opts...)
	}
	appendConn, err := dial("write")
	if err != nil {
		return nil, nil, nil, err
	}
	readConn, err := dial("read")
	if err != nil {
		_ = appendConn.Close()
		return nil, nil, nil, err
	}
	closeConns := func() { _ = readConn.Close(); _ = appendConn.Close() }
	if readConn.Target() == appendConn.Target() {
		closeConns()
		return nil, nil, nil, errors.New("audit-read and audit-write require separate warehouse gateways")
	}
	writeClient, readClient := wh.NewWarehouseClient(appendConn), wh.NewWarehouseClient(readConn)
	writer, err := infra.NewWarehouseAuditWriter(store, writeClient, dataset)
	if err == nil {
		caps, e := writeClient.Capabilities(probe, &wh.CapabilitiesRequest{})
		if e != nil {
			err = fmt.Errorf("audit-write capabilities: %w", e)
		} else if caps.GetBackend() != "bigquery" || !caps.GetStreamingInsert() {
			err = errors.New("audit-write requires BigQuery streaming inserts")
		}
	}
	if err != nil {
		closeConns()
		return nil, nil, nil, err
	}
	reader, err := infra.NewWarehouseAuditReader(readClient, dataset)
	if err == nil {
		err = reader.VerifyWarehouse(probe)
	}
	if err != nil {
		closeConns()
		return nil, nil, nil, err
	}
	return closeConns, writer, reader, nil
}
