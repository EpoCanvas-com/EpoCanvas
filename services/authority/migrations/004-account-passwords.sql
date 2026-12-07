CREATE TABLE IF NOT EXISTS ecas_account_passwords (
    account_id TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    FOREIGN KEY (account_id) REFERENCES ecas_accounts(account_id) ON DELETE CASCADE
);
