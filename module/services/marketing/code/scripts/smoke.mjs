import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:net";
import { setTimeout as delay } from "node:timers/promises";

// Next's standalone entry point treats zero as its default port. Ask the OS
// for a candidate and retry if another listener binds it during the handoff.
async function candidatePort() {
  const reservation = createServer();
  reservation.listen(0, "127.0.0.1");
  await once(reservation, "listening");
  const { port } = reservation.address();
  await new Promise((resolve, reject) => reservation.close(error => error ? reject(error) : resolve()));
  return port;
}

const release = `smoke-${randomUUID()}`;

async function startStandalone() {
  for (let retry = 0; retry < 5; retry += 1) {
    const port = await candidatePort();
    const origin = `http://127.0.0.1:${port}`;
    const child = spawn(process.execPath, [".next/standalone/server.js"], {
      env: {
        ...process.env,
        HOSTNAME: "127.0.0.1",
        MARKETING_ENABLED: "true",
        MARKETING_INDEXABLE: "false",
        MARKETING_RELEASE: release,
        MARKETING_STRICT_READINESS: "0",
        NODE_ENV: "production",
        PORT: String(port),
      },
      stdio: ["ignore", "pipe", "pipe"],
    });

    let output = "";
    child.stdout.on("data", (chunk) => {
      output += chunk;
    });
    child.stderr.on("data", (chunk) => {
      output += chunk;
    });

    let childError;
    child.once("error", error => { childError = error; });
    try {
      for (let attempt = 0; attempt < 80; attempt += 1) {
        if (childError) throw childError;
        if (child.exitCode !== null || child.signalCode !== null) {
          if (output.includes("EADDRINUSE")) break;
          throw new Error(output);
        }
        try {
          const response = await fetch(`${origin}/api/health`);
          // Confirm the process behind the response is this run's child.
          if (response.ok && (await response.json()).release === release) return { child, origin };
        } catch {}
        await delay(250);
      }
      if (!output.includes("EADDRINUSE")) throw new Error(`marketing server did not become healthy\n${output}`);
    } catch (error) {
      child.kill("SIGTERM");
      throw error;
    }
  }
  throw new Error("marketing smoke could not bind a listener after five attempts");
}

const { child, origin } = await startStandalone();
try {
  const healthResponse = await fetch(`${origin}/api/health`);
  assert.match(healthResponse.headers.get("cache-control") ?? "", /no-store/);
  const health = await healthResponse.json();
  assert.deepEqual(health, {
    status: "ok",
    service: "marketing",
    release,
    enabled: true,
  });

  // Exercise the actual URL used by the pinned agent's Kubernetes probes.
  const probeResponse = await fetch(`${origin}/api/healthz`);
  assert.equal(probeResponse.status, 200);
  assert.match(probeResponse.headers.get("cache-control") ?? "", /no-store/);
  assert.deepEqual(await probeResponse.json(), health);

  const home = await fetch(origin);
  assert.equal(home.status, 200);
  assert.doesNotMatch(
    home.headers.get("cache-control") ?? "",
    /private|no-store/,
  );
  assert.match(
    home.headers.get("content-security-policy") ?? "",
    /script-src 'self' 'unsafe-inline'/,
  );
  const homeDocument = await home.text();
  assert.match(homeDocument, /One starter\. Two deployables\./);
  assert.match(homeDocument, /<script/);
  assert.match(homeDocument, /property="og:image"/);
  assert.match(homeDocument, /name="twitter:card" content="summary_large_image"/);
  assert.match(homeDocument, /name="twitter:image"/);

  const pricing = await fetch(`${origin}/pricing`);
  assert.equal(pricing.status, 200);
  const pricingDocument = await pricing.text();
  assert.match(pricingDocument, /Plans from the checkout catalog/);
  // Next prerenders pricing. Run smoke with the catalog settings used for the build.
  if (!process.env.MARKETING_CATALOG_URL) {
    assert.match(pricingDocument, /Public pricing is not configured/);
  } else if (process.env.MARKETING_CATALOG_URL === "https://catalog.invalid") {
    assert.match(pricingDocument, /Pricing is temporarily unavailable/);
  }

  const readiness = await fetch(`${origin}/api/readiness`);
  assert.equal(readiness.status, 200);
  assert.match(readiness.headers.get("cache-control") ?? "", /no-store/);
  assert.equal((await readiness.json()).status, "ready");
} finally {
  child.kill("SIGTERM");
}
