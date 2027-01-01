# Initial platform super administrator bootstrap

The initial platform super administrator is provisioned only through the dedicated CLI. Public registration cannot request or assign this protected role.

## Preconditions

- Apply the approved schema migrations through 018 to the intended database.
- Configure the database, national-ID HMAC keyring, and national-ID AES-256-GCM key.
- Ensure no active platform super administrator already exists.
- Run the commands on a trusted administration host.

## Issue a one-time token

```cmd
npm run platform:bootstrap -- issue
```

The CLI stores only a SHA-256 digest and a 15-minute expiry in
`platform_bootstrap_state`. The plaintext token is printed once. Do not put it
in command-line arguments, logs, source control, or tickets.

## Complete bootstrap

Provide JSON through standard input; do not pass the token or password as
command-line arguments. The object must contain `token`, `nationalId`, and
`password`.

Example PowerShell pattern using a protected temporary input source:

```powershell
Get-Content -Raw -Path $env:PLATFORM_BOOTSTRAP_INPUT_FILE |
  npm run platform:bootstrap -- complete
```

The input file must be created and protected by the operator, then securely
removed after the operation. Avoid putting the secret JSON directly in shell
history.

On success, the CLI atomically creates the user, credential, verified
national-ID identifier and `system_bootstrap` platform role assignment, then
consumes the one-time token and marks bootstrap complete. It does not create a
session or issue access/refresh tokens.

The token cannot be reused. A completed bootstrap cannot be repeated through
this CLI. If the token expires before use, issue a new one through the CLI.
