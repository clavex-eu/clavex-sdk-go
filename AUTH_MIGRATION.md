# Management authentication

For supported REST operations pass a tenant-scoped management key to WithAPIKey. Grant only the permissions needed by the operation. For example, adding a member requires authority to write the target group. The caller must handle errors and reconcile an uncertain write before any new request.

WithToken accepts a separately issued, authorized management JWT. Its issuer and renewal remain the caller's responsibility. The SDK cannot obtain one by signing in with a password. WithCredentials and Auth.Login return a migration error before sending a request. Never copy a browser session into a bearer header or substitute an OAuth access token.

The legacy Users.List and Groups.List contracts do not decode paginated envelopes. Use point lookups for known identifiers. Do not treat the first page as a complete inventory.
