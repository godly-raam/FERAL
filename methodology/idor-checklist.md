# Web access-control and session checklist

Sample methodology for local lab engagements. Ingested, chunked and embedded
locally; only the top-k retrieved chunks reach the planner.

## Object identifiers (IDOR)

- Enumerate sequential numeric object ids on object endpoints and compare responses across two accounts
- Replay another user's basket id with your own session token and check whether the body contains their data
- Replace UUIDs in object paths with another user's UUID and compare status codes and bodies
- Test missing-resource ids to tell a genuine authorization bug from a generic error page

## Session handling

- Try a JWT alg=none downgrade on the session token and replay it against an authenticated endpoint
- Check whether logout invalidates the token server-side by replaying it after sign-out
- Swap the session cookie between two accounts and look for cross-user data

## Injection and disclosure

- Probe reflected query parameters for script injection and confirm with a unique marker
- Request backup, source-map and config paths and confirm with unique file contents rather than 200 status alone
- Test server-side URL parameters against a local listener you control
