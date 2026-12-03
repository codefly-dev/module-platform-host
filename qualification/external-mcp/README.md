# External MCP on the local host

From this directory, run the following with Docker running and the repository's CI version of Codefly on PATH. Set `CODEFLY_BINARY` to select another absolute binary path. The suite needs Node, npm, jq, patch and a Playwright Chromium installation.

```sh
npm ci
npx playwright install chromium --only-shell
npm test
```

The suite starts a fresh Codefly composition from the host in this checkout and a CLI-scaffolded solution. The fixture patch removes the solution's optional frontend declaration. Its install step, policy, MCP server and overview tool come from the scaffold. The host serves both browser pages. Codefly resolves the public origin from the actual frontend endpoint, including when another run holds its preferred port.

An SDK client follows the challenge and both resource discovery URLs. Chromium selects Carol and approves the requested resource. The client exchanges its PKCE code, rotates its refresh token, lists and calls the overview tool, and checks that the original refresh token is spent. The host API refuses the scoped access token. Bob signs in and consents in a fresh browser context and the gateway refuses his tool request. A failed run prints its private scratch directory for diagnosis.

## Qualification with a published client document

To exercise an external client interactively, start the same fixture in one terminal. The single admitted document below belongs to Claude Code. Leave this run open through the callback.

```sh
root=$(mktemp -d "${TMPDIR:-/tmp}/host-mcp-XXXXXX")
MCP_CLIENT_METADATA_URL=https://claude.ai/oauth/claude-code-client-metadata ./compose.sh "$root"
```

Read the frontend's actual origin from `codefly show network --naming-scope <scratch-directory-name>` inside the generated workspace. In a disposable Claude Code project, add the HTTP server at that origin followed by `/api/solutions/mcp-proof/proxy/mcp`. Run `claude mcp login --no-browser <server-name>` from an interactive terminal and open the displayed authorization URL in the local browser.

Select Carol Davis, review the displayed solution resource and the verified client origin, and approve. The browser returns to the client's loopback listener. Check the terminal's successful sign-in and the connected status in `claude mcp get <server-name>`. Log out with `claude mcp logout <server-name>`. Stop the composition with Ctrl-C.
