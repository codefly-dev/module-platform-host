import { afterEach, expect, it, vi } from "vitest";
import { grantOAuthAuthorization, validateOAuthAuthorization } from "../src/browser-oauth.js";

const request = {
  responseType: "code", clientId: "example-addin", redirectUri: "https://client.example/callback",
  codeChallenge: "pkce-challenge", codeChallengeMethod: "S256", state: "opaque",
  scope: "offline_access", resource: "https://host.example/api/solutions/example/proxy/mcp",
};
afterEach(() => vi.unstubAllGlobals());

it("binds validation and grant to the same PKCE, resource and scope", async () => {
  const send = vi.fn()
    .mockResolvedValueOnce(Response.json({ client_name: "Example", client_origin: "example-addin", client_source: "registry", requires_consent: true, scope: request.scope, resource: request.resource, issuer: "https://host.example" }))
    .mockResolvedValueOnce(Response.json({ code: "granted", issuer: "https://host.example" }));
  vi.stubGlobal("fetch", send);
  const result = await validateOAuthAuthorization(request);
  expect(result).toMatchObject({ ok: true, value: { requiresConsent: true, scope: request.scope, resource: request.resource } });
  expect(await grantOAuthAuthorization(request, "signed-session", true)).toMatchObject({ ok: true, value: { code: "granted" } });
  expect(send.mock.calls.map(([path]) => path)).toEqual(["/v1/oauth2/authorize/validate", "/v1/oauth2/authorize/grant"]);
  for (const [,init] of send.mock.calls) {
    expect(JSON.parse(init.body)).toMatchObject({ client_id: request.clientId, redirect_uri: request.redirectUri, code_challenge: request.codeChallenge, code_challenge_method: "S256", scope: request.scope, resource: request.resource });
  }
  expect(JSON.parse(send.mock.calls[1][1].body).consent_granted).toBe(true);
  expect(send.mock.calls[1][1].headers.Authorization).toBe("Bearer signed-session");
});

it("retains the refusal and never assumes a missing consent decision means approved", async () => {
  vi.stubGlobal("fetch", vi.fn()
    .mockResolvedValueOnce(Response.json({ client_source: "registry", client_origin: "example" }))
    .mockResolvedValueOnce(Response.json({ error: "invalid_scope", redirectable: false }, { status: 400 })));
  expect(await validateOAuthAuthorization(request)).toEqual({ ok: false, status: 503, refusal: null });
  expect(await validateOAuthAuthorization(request)).toMatchObject({ ok: false, status: 400, refusal: { error: "invalid_scope", redirectable: false } });
});
