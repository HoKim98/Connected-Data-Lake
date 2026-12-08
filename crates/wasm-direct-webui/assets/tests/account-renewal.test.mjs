import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";

const hook = registerHooks({resolve(specifier, context, next) {
  return next(specifier === "/assets/requests.js" ? new URL("../requests.js",import.meta.url).href : specifier,context);
}});
const {AccountWorkspace} = await import("../accounts.js");
hook.deregister();

const issuer = "https://identity.example/realms/team";
const endpoint = `${issuer}/token`;
const session = {access_token:"old", refresh_token:"kept", provider:{issuer,clientId:"console"}, user:{sub:"member"}};

function workspace(t, fetch, renewedClaims) {
  t.mock.method(globalThis,"fetch",fetch);
  const claims = token => token === "renewed" ? renewedClaims : {};
  return new AccountWorkspace({claims});
}

test("automatic renewal reaches the issuer and keeps the previous refresh token when it is omitted", async t => {
  const calls = [];
  const accounts = workspace(t,async (url,options) => {
    calls.push([url,options.method,options.body?.get("refresh_token")]);
    assert.ok(options.signal);
    return Response.json(url === endpoint ? {access_token:"renewed"} : {issuer,token_endpoint:endpoint});
  }, {iss:issuer, sub:"member", exp:Date.now()/1000+30});
  assert.equal((await accounts.renew(session)).refresh_token,"kept");
  assert.deepEqual(calls,[[`${issuer}/.well-known/openid-configuration`,undefined,undefined],[endpoint,"POST","kept"]]);
});

test("an expired grant and an expired renewal response leave the original session intact", async t => {
  const metadata = {issuer,token_endpoint:endpoint};
  const denied = workspace(t,async url => url === endpoint
    ? Response.json({error:"invalid_grant"},{status:400}) : Response.json(metadata));
  await assert.rejects(denied.renew(session),{status:400,code:"invalid_grant"});
  t.mock.restoreAll();
  const expired = workspace(t,async url => Response.json(url === endpoint ? {access_token:"renewed"} : metadata),
    {iss:issuer, sub:"member", exp:Date.now()/1000-1});
  await assert.rejects(expired.renew(session),/expired access token/);
  assert.equal(session.access_token,"old");
});
