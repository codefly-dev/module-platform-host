package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/codefly-dev/module-platform-host/module/tools/modulepackage"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(arguments []string) error {
	if len(arguments) == 0 {
		return fmt.Errorf("usage: module-package <validate|build|sign-provenance|run-generators|sync-embedded-fixtures|run-conformance|verify-host-interfaces|verify-release-policy|verify-release-ref|verify-release-ancestry>")
	}
	switch arguments[0] {
	case "verify-host-interfaces":
		flags := flag.NewFlagSet("verify-host-interfaces", flag.ContinueOnError)
		moduleRoot := flags.String("module", ".", "module package root")
		interfaces := flags.String("interfaces", "", "codefly-dev/authority's interfaces/ tree at the revision the services' go.mod pin")
		revision := flags.String("revision", "", "the commit that tree was read at, held to the go.mod pin (optional)")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		return modulepackage.VerifyHostInterfaces(modulepackage.HostInterfaceOptions{
			ModuleRoot:    *moduleRoot,
			InterfacesDir: *interfaces,
			Revision:      *revision,
		}, os.Stdout)
	case "validate":
		flags := flag.NewFlagSet("validate", flag.ContinueOnError)
		moduleRoot := flags.String("module", ".", "module package root")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		manifest, err := modulepackage.ReadManifest(*moduleRoot)
		if err != nil {
			return err
		}
		fmt.Printf("%s@%s\n", manifest.ID, manifest.Version)
		return nil
	case "build":
		flags := flag.NewFlagSet("build", flag.ContinueOnError)
		repositoryRoot := flags.String("repository-root", ".", "git repository root")
		output := flags.String("output", "release", "release asset directory")
		commit := flags.String("commit", "", "exact release commit")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		metadata, err := modulepackage.Build(modulepackage.BuildOptions{
			RepositoryRoot: *repositoryRoot,
			OutputDir:      *output,
			Commit:         *commit,
		})
		if err != nil {
			return err
		}
		fmt.Println(metadata.Artifact.Digest)
		return nil
	case "sign-provenance":
		flags := flag.NewFlagSet("sign-provenance", flag.ContinueOnError)
		moduleRoot := flags.String("module", "module", "module package root")
		releaseDir := flags.String("release", "release", "release asset directory")
		repository := flags.String("repository", modulepackage.PackageRepository, "canonical repository URL")
		tag := flags.String("tag", "", "release tag")
		commit := flags.String("commit", "", "release commit")
		identity := flags.String("identity", modulepackage.ReleaseSignatureIdentity, "trusted signing identity")
		publicKey := flags.String("public-key", "", "base64 Ed25519 public key configured in Core's trust policy")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		privateKey, err := io.ReadAll(io.LimitReader(os.Stdin, 16*1024))
		if err != nil {
			return fmt.Errorf("read provenance private key: %w", err)
		}
		provenance, err := modulepackage.SignRelease(modulepackage.SignOptions{
			ModuleRoot:        *moduleRoot,
			ReleaseDir:        *releaseDir,
			Repository:        *repository,
			Ref:               *tag,
			Commit:            *commit,
			SignatureIdentity: *identity,
			PrivateKey:        privateKey,
			ExpectedPublicKey: []byte(*publicKey),
		})
		if err != nil {
			return err
		}
		fmt.Println(provenance.ArtifactDigest)
		return nil
	case "sync-embedded-fixtures":
		flags := flag.NewFlagSet(arguments[0], flag.ContinueOnError)
		moduleRoot := flags.String("module", ".", "module package root")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		return modulepackage.SyncEmbeddedFixtures(*moduleRoot)
	case "run-generators", "run-conformance":
		flags := flag.NewFlagSet(arguments[0], flag.ContinueOnError)
		moduleRoot := flags.String("module", ".", "module package root")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		manifest, err := modulepackage.ReadManifest(*moduleRoot)
		if err != nil {
			return err
		}
		if arguments[0] == "run-generators" {
			return modulepackage.RunGenerators(*moduleRoot, manifest)
		}
		return modulepackage.RunConformanceSuites(*moduleRoot, manifest)
	case "verify-release-ref":
		flags := flag.NewFlagSet("verify-release-ref", flag.ContinueOnError)
		moduleRoot := flags.String("module", "module", "module package root")
		tag := flags.String("tag", "", "release tag")
		commit := flags.String("commit", "", "release commit")
		remoteRefsPath := flags.String("remote-refs", "", "git ls-remote output file")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		manifest, err := modulepackage.ReadManifest(*moduleRoot)
		if err != nil {
			return err
		}
		body, err := os.ReadFile(filepath.Clean(*remoteRefsPath))
		if err != nil {
			return fmt.Errorf("read remote refs: %w", err)
		}
		return modulepackage.ValidateReleaseRef(manifest, *tag, *commit, string(body))
	case "verify-release-policy":
		flags := flag.NewFlagSet("verify-release-policy", flag.ContinueOnError)
		settingsPath := flags.String("settings", "", "GitHub immutable release settings response")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		body, err := os.ReadFile(filepath.Clean(*settingsPath))
		if err != nil {
			return fmt.Errorf("read immutable release settings: %w", err)
		}
		return modulepackage.ValidateImmutableReleaseSettings(body)
	case "verify-release-ancestry":
		flags := flag.NewFlagSet("verify-release-ancestry", flag.ContinueOnError)
		repositoryRoot := flags.String("repository-root", ".", "git repository root")
		commit := flags.String("commit", "", "release commit")
		trustedRef := flags.String("trusted-ref", "origin/main", "trusted release branch ref")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		return modulepackage.ValidateReleaseAncestry(*repositoryRoot, *commit, *trustedRef)
	default:
		return fmt.Errorf("unknown command %q", arguments[0])
	}
}
