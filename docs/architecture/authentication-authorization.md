# Authentication and authorization

```mermaid
sequenceDiagram
  participant Ad as Administrator
  participant In as ingest
  participant Ag as Agent
  Ad->>In: create short-lived enrollment token
  Ag->>In: enroll with token
  In-->>Ag: agent identity
  Ag->>In: events with that identity
```

Console roles are `viewer`, `analyst`, `admin` and `super_admin` (`backend/api/src/auth.js`). Permissions are checked in the API.
Dispatching a response command is a separate permission held only by `super_admin`, after approval.
There is no SSO or MFA.
