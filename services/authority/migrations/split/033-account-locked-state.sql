-- A locked account remains identifiable, with protected activity denied by the active-account gate.
ALTER TABLE public.ecas_accounts DROP CONSTRAINT ecas_accounts_account_state_check;
ALTER TABLE public.ecas_accounts ADD CONSTRAINT ecas_accounts_account_state_check
    CHECK (account_state IN ('active','locked','terminal'));
