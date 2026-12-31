-- Console user accounts created from the Administration > Users screen.
-- The three built-in logins (admin / analyst / viewer, from the deployment secrets) are NOT stored here: they always work, so an
-- administrator can never be locked out by a bad edit. Passwords are stored only as salted scrypt hashes, never in clear text.
-- A change is a new row (ReplacingMergeTree keeps the newest per username); nothing is ever deleted, accounts are disabled instead.
CREATE TABLE IF NOT EXISTS siem.app_users
(
    username      String,
    role          LowCardinality(String),                 -- viewer | analyst | admin
    salt          String,                                  -- hex
    pw_hash       String,                                  -- hex, scrypt(password, salt, 64)
    disabled      UInt8 DEFAULT 0,
    pw_changed_ts DateTime64(3, 'UTC'),                    -- sessions issued before this are rejected
    created_by    String,
    created_ts    DateTime64(3, 'UTC'),
    updated_by    String,
    updated_ts    DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_ts)
ORDER BY username;
