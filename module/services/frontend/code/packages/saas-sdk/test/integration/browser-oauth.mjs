import assert from "node:assert/strict";
import { validateOAuthAuthorization } from "@codefly-dev/saas-sdk/browser-oauth";

const gateway = {
 base: process.argv[2],
 headers: new Headers({
   "Content-Type":"application/json",
   "X-Codefly-Gateway-Token":"test-gateway-token",
   "X-Codefly-Public-Origin":"https://host.example.com",
 }),
};
const request = {
 responseType: "code", clientId:"example-addin", redirectUri:"https://addin.example.com/auth/callback",
 codeChallenge:"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", codeChallengeMethod:"S256",
 state:"client-state", scope:"offline_access", resource:"https://host.example.com/api/solutions/example/proxy/mcp",
};
const resolved = await validateOAuthAuthorization(request, gateway);
assert.equal(resolved.ok, true);
assert.equal(resolved.value.resource, request.resource);
assert.equal(resolved.value.scope, request.scope);
assert.equal(resolved.value.requiresConsent, true);
const refused = await validateOAuthAuthorization({...request, scope: "unsupported"}, gateway);
assert.equal(refused.ok, false);
assert.equal(refused.status, 400);
assert.equal(refused.refusal.error, "invalid_scope");
