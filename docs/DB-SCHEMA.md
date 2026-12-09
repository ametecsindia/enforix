# Database schema

Generated 2026-12-09 from the code (server: `licensing.Migrate`, `central.Migrate`, `portal.Migrate` run on an
empty PostgreSQL 16 database, then `pg_dump --schema-only`; endpoint: `pkg/store/store.go`). Regenerate after any
migration change. Migrations are additive and run automatically at start.

## Server (PostgreSQL, Licence Manager / Central / Portal)

| Table | Holds | Personal data |
|---|---|---|
| customers | customer organisation: name, GSTIN, state, contact e-mail and phone (customer's own, for billing), claimed e-mail domain | customer contact e-mail/phone |
| subscriptions | seats, term, price, status (payment_pending → paid → …), approver | no |
| activation_codes | hashed activation codes per subscription | no |
| activations | one row per activated PC: device key fingerprint, hashed hardware ID, PC name, Windows/ENFORIX version, state | PC name only (no user or employee details, by design) |
| trials | one trial per hashed hardware ID / per customer | no |
| audit_log | append-only record of every server-side change (actor, action, object) | staff/portal e-mail as actor |
| settings | server settings (trial length, SMTP host/user; never the SMTP password) | no |
| staff, staff_sessions | ENFORIX Central staff accounts (password hash, TOTP secret), sessions | staff name/e-mail |
| portal_users, portal_sessions | customer portal sign-ins (password hash, verification state) | customer contact name/e-mail |
| orders | portal orders, payment reference, amount, status | no |
| invoice_seq, invoices | per-FY invoice numbering and frozen invoice snapshots | billing contact on invoice |
| tickets, ticket_messages | support tickets | what the customer writes |
| schema_migrations | applied migration versions | no |

## Endpoint (SQLite, `C:\ProgramData\ENFORIX\enforix.db`, SYSTEM + Administrators only)

| Table | Holds |
|---|---|
| settings (k, v) | licence envelope, organisation, asset/employee details typed by the admin (stay on the PC), ENFORIX admin hash, lockout and reset state, uninstall authorisation, client logo |
| policy_versions | every policy applied, with snapshot for rollback and verification result |
| log | security and administrator events, SHA-256 hash chain (`prev_hash` → `hash`) |
| checkpoints | device-signed chain heads (tamper evidence) |
| reports | generated report IDs, kind and SHA-256 |
| assessments | Windows posture assessment results |

```sql
CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS policy_versions (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  policy_id TEXT NOT NULL, version TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('draft','applied','verified','failed','rolled_back','superseded')),
  body TEXT NOT NULL, snapshot TEXT, actor TEXT NOT NULL, created_at TEXT NOT NULL, verify_result TEXT);
CREATE TABLE IF NOT EXISTS log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL CHECK (kind IN ('security','admin')),
  ts TEXT NOT NULL, type TEXT NOT NULL, control_id TEXT, action TEXT, outcome TEXT,
  policy_version TEXT, actor TEXT, detail TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS log_ts ON log(ts);
CREATE TABLE IF NOT EXISTS checkpoints (seq INTEGER PRIMARY KEY, head_hash TEXT NOT NULL, ts TEXT NOT NULL, envelope TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reports (report_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, kind TEXT NOT NULL, sha256 TEXT NOT NULL, path TEXT);
CREATE TABLE IF NOT EXISTS assessments (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, body TEXT NOT NULL);
```

## Server DDL (pg_dump --schema-only)

```sql
\restrict gPbaq5kUEfzAivj3eNNec5hS3IFEaux6eRRIWCFGBiVocIgh3FXmlatNU22zjpD
CREATE TABLE public.activation_codes (
    code_hash text NOT NULL,
    subscription_id text NOT NULL,
    revoked boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.activations (
    id text NOT NULL,
    subscription_id text NOT NULL,
    device_fp text NOT NULL,
    device_pub bytea NOT NULL,
    device_name text DEFAULT ''::text NOT NULL,
    app_version text DEFAULT ''::text NOT NULL,
    os_version text DEFAULT ''::text NOT NULL,
    state text NOT NULL,
    offline boolean DEFAULT false NOT NULL,
    activated_at timestamp with time zone DEFAULT now() NOT NULL,
    ended_at timestamp with time zone,
    end_reason text,
    last_refresh_at timestamp with time zone,
    last_request_ts timestamp with time zone,
    valid_until timestamp with time zone,
    hardware_id text,
    CONSTRAINT activations_device_fp_check CHECK ((device_fp ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT activations_state_check CHECK ((state = ANY (ARRAY['active'::text, 'released'::text, 'transferred'::text, 'revoked'::text])))
);
CREATE TABLE public.audit_log (
    id bigint NOT NULL,
    ts timestamp with time zone DEFAULT now() NOT NULL,
    actor text NOT NULL,
    action text NOT NULL,
    entity text NOT NULL,
    entity_id text NOT NULL,
    detail jsonb
);
CREATE SEQUENCE public.audit_log_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE public.audit_log_id_seq OWNED BY public.audit_log.id;
CREATE TABLE public.customers (
    id text NOT NULL,
    name text NOT NULL,
    gstin text,
    state_code text,
    email text,
    phone text,
    status text DEFAULT 'active'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    email_domain text,
    CONSTRAINT customers_gstin_check CHECK (((gstin IS NULL) OR (gstin ~ '^[0-9]{2}[A-Z0-9]{10}[0-9A-Z]Z[0-9A-Z]$'::text))),
    CONSTRAINT customers_name_check CHECK (((length(name) >= 2) AND (length(name) <= 200))),
    CONSTRAINT customers_phone_check CHECK (((phone IS NULL) OR (phone ~ '^\+91[6-9][0-9]{9}$'::text))),
    CONSTRAINT customers_state_code_check CHECK (((state_code IS NULL) OR (state_code ~ '^[0-9]{2}$'::text))),
    CONSTRAINT customers_status_check CHECK ((status = ANY (ARRAY['active'::text, 'suspended'::text, 'closed'::text])))
);
CREATE TABLE public.invoice_seq (
    fy text NOT NULL,
    n integer NOT NULL
);
CREATE TABLE public.invoices (
    id text NOT NULL,
    order_id text NOT NULL,
    customer_id text NOT NULL,
    issued_at timestamp with time zone DEFAULT now() NOT NULL,
    sandbox boolean NOT NULL,
    snapshot jsonb NOT NULL
);
CREATE TABLE public.orders (
    id text NOT NULL,
    customer_id text NOT NULL,
    seats integer NOT NULL,
    years integer NOT NULL,
    taxable_paise bigint NOT NULL,
    cgst_paise bigint NOT NULL,
    sgst_paise bigint NOT NULL,
    igst_paise bigint NOT NULL,
    total_paise bigint NOT NULL,
    state text NOT NULL,
    gateway text NOT NULL,
    payment_id text,
    subscription_id text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    paid_at timestamp with time zone,
    CONSTRAINT orders_seats_check CHECK (((seats >= 1) AND (seats <= 100000))),
    CONSTRAINT orders_state_check CHECK ((state = ANY (ARRAY['created'::text, 'paid'::text, 'failed'::text]))),
    CONSTRAINT orders_years_check CHECK (((years >= 1) AND (years <= 3)))
);
CREATE TABLE public.portal_sessions (
    token_hash text NOT NULL,
    user_id text NOT NULL,
    csrf text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    seen_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.portal_users (
    id text NOT NULL,
    customer_id text NOT NULL,
    email text NOT NULL,
    name text NOT NULL,
    pw_hash text NOT NULL,
    verified boolean DEFAULT false NOT NULL,
    verify_hash text,
    verify_until timestamp with time zone,
    fails integer DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    verify_tries integer DEFAULT 0 NOT NULL
);
CREATE TABLE public.schema_migrations (
    version integer NOT NULL,
    applied_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.settings (
    key text NOT NULL,
    value jsonb NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.staff (
    id text NOT NULL,
    email text NOT NULL,
    name text NOT NULL,
    role text NOT NULL,
    pw_hash text NOT NULL,
    totp_secret text NOT NULL,
    totp_ok boolean DEFAULT false NOT NULL,
    must_change boolean DEFAULT true NOT NULL,
    disabled boolean DEFAULT false NOT NULL,
    fails integer DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT staff_email_check CHECK ((email ~ '^[^@\s]+@[^@\s]+$'::text)),
    CONSTRAINT staff_role_check CHECK ((role = ANY (ARRAY['owner'::text, 'admin'::text, 'support'::text])))
);
CREATE TABLE public.staff_sessions (
    token_hash text NOT NULL,
    staff_id text NOT NULL,
    csrf text NOT NULL,
    mfa boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    seen_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.subscriptions (
    id text NOT NULL,
    customer_id text NOT NULL,
    seats integer NOT NULL,
    state text NOT NULL,
    term_start timestamp with time zone NOT NULL,
    term_end timestamp with time zone NOT NULL,
    grace_days integer DEFAULT 15 NOT NULL,
    trial boolean DEFAULT false NOT NULL,
    complimentary boolean DEFAULT false NOT NULL,
    approved_by text,
    price_snapshot jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT subscriptions_check CHECK ((term_end > term_start)),
    CONSTRAINT subscriptions_check1 CHECK (((NOT (trial OR complimentary)) OR (approved_by IS NOT NULL))),
    CONSTRAINT subscriptions_grace_days_check CHECK (((grace_days >= 0) AND (grace_days <= 90))),
    CONSTRAINT subscriptions_seats_check CHECK (((seats > 0) AND (seats <= 100000))),
    CONSTRAINT subscriptions_state_check CHECK ((state = ANY (ARRAY['created'::text, 'payment_pending'::text, 'paid'::text, 'cancelled'::text, 'revoked'::text])))
);
CREATE TABLE public.ticket_messages (
    id bigint NOT NULL,
    ticket_id text NOT NULL,
    author text NOT NULL,
    body text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ticket_messages_body_check CHECK (((length(body) >= 1) AND (length(body) <= 10000)))
);
CREATE SEQUENCE public.ticket_messages_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE public.ticket_messages_id_seq OWNED BY public.ticket_messages.id;
CREATE TABLE public.tickets (
    id text NOT NULL,
    customer_id text NOT NULL,
    subject text NOT NULL,
    status text DEFAULT 'open'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT tickets_status_check CHECK ((status = ANY (ARRAY['open'::text, 'answered'::text, 'closed'::text]))),
    CONSTRAINT tickets_subject_check CHECK (((length(subject) >= 3) AND (length(subject) <= 200)))
);
CREATE TABLE public.trials (
    hardware_id text NOT NULL,
    customer_id text NOT NULL,
    device_fp text NOT NULL,
    started_at timestamp with time zone NOT NULL,
    ends_at timestamp with time zone NOT NULL,
    CONSTRAINT trials_hardware_id_check CHECK ((hardware_id ~ '^[0-9a-f]{64}$'::text))
);
ALTER TABLE ONLY public.audit_log ALTER COLUMN id SET DEFAULT nextval('public.audit_log_id_seq'::regclass);
ALTER TABLE ONLY public.ticket_messages ALTER COLUMN id SET DEFAULT nextval('public.ticket_messages_id_seq'::regclass);
ALTER TABLE ONLY public.activation_codes
    ADD CONSTRAINT activation_codes_pkey PRIMARY KEY (code_hash);
ALTER TABLE ONLY public.activations
    ADD CONSTRAINT activations_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.audit_log
    ADD CONSTRAINT audit_log_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.customers
    ADD CONSTRAINT customers_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.invoice_seq
    ADD CONSTRAINT invoice_seq_pkey PRIMARY KEY (fy);
ALTER TABLE ONLY public.invoices
    ADD CONSTRAINT invoices_order_id_key UNIQUE (order_id);
ALTER TABLE ONLY public.invoices
    ADD CONSTRAINT invoices_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.orders
    ADD CONSTRAINT orders_payment_id_key UNIQUE (payment_id);
ALTER TABLE ONLY public.orders
    ADD CONSTRAINT orders_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.portal_sessions
    ADD CONSTRAINT portal_sessions_pkey PRIMARY KEY (token_hash);
ALTER TABLE ONLY public.portal_users
    ADD CONSTRAINT portal_users_email_key UNIQUE (email);
ALTER TABLE ONLY public.portal_users
    ADD CONSTRAINT portal_users_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.schema_migrations
    ADD CONSTRAINT schema_migrations_pkey PRIMARY KEY (version);
ALTER TABLE ONLY public.settings
    ADD CONSTRAINT settings_pkey PRIMARY KEY (key);
ALTER TABLE ONLY public.staff
    ADD CONSTRAINT staff_email_key UNIQUE (email);
ALTER TABLE ONLY public.staff
    ADD CONSTRAINT staff_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.staff_sessions
    ADD CONSTRAINT staff_sessions_pkey PRIMARY KEY (token_hash);
ALTER TABLE ONLY public.subscriptions
    ADD CONSTRAINT subscriptions_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.ticket_messages
    ADD CONSTRAINT ticket_messages_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.tickets
    ADD CONSTRAINT tickets_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.trials
    ADD CONSTRAINT trials_pkey PRIMARY KEY (hardware_id);
CREATE UNIQUE INDEX activations_one_active ON public.activations USING btree (subscription_id, device_fp) WHERE (state = 'active'::text);
CREATE INDEX activations_sub_state ON public.activations USING btree (subscription_id, state);
CREATE UNIQUE INDEX customers_domain_unique ON public.customers USING btree (email_domain) WHERE (email_domain IS NOT NULL);
CREATE UNIQUE INDEX customers_gstin_unique ON public.customers USING btree (gstin) WHERE (gstin IS NOT NULL);
CREATE INDEX subscriptions_customer ON public.subscriptions USING btree (customer_id);
CREATE UNIQUE INDEX subscriptions_one_trial ON public.subscriptions USING btree (customer_id) WHERE trial;
ALTER TABLE ONLY public.activation_codes
    ADD CONSTRAINT activation_codes_subscription_id_fkey FOREIGN KEY (subscription_id) REFERENCES public.subscriptions(id);
ALTER TABLE ONLY public.activations
    ADD CONSTRAINT activations_subscription_id_fkey FOREIGN KEY (subscription_id) REFERENCES public.subscriptions(id);
ALTER TABLE ONLY public.invoices
    ADD CONSTRAINT invoices_customer_id_fkey FOREIGN KEY (customer_id) REFERENCES public.customers(id);
ALTER TABLE ONLY public.invoices
    ADD CONSTRAINT invoices_order_id_fkey FOREIGN KEY (order_id) REFERENCES public.orders(id);
ALTER TABLE ONLY public.orders
    ADD CONSTRAINT orders_customer_id_fkey FOREIGN KEY (customer_id) REFERENCES public.customers(id);
ALTER TABLE ONLY public.portal_sessions
    ADD CONSTRAINT portal_sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.portal_users(id);
ALTER TABLE ONLY public.portal_users
    ADD CONSTRAINT portal_users_customer_id_fkey FOREIGN KEY (customer_id) REFERENCES public.customers(id);
ALTER TABLE ONLY public.staff_sessions
    ADD CONSTRAINT staff_sessions_staff_id_fkey FOREIGN KEY (staff_id) REFERENCES public.staff(id);
ALTER TABLE ONLY public.subscriptions
    ADD CONSTRAINT subscriptions_customer_id_fkey FOREIGN KEY (customer_id) REFERENCES public.customers(id);
ALTER TABLE ONLY public.ticket_messages
    ADD CONSTRAINT ticket_messages_ticket_id_fkey FOREIGN KEY (ticket_id) REFERENCES public.tickets(id);
ALTER TABLE ONLY public.tickets
    ADD CONSTRAINT tickets_customer_id_fkey FOREIGN KEY (customer_id) REFERENCES public.customers(id);
ALTER TABLE ONLY public.trials
    ADD CONSTRAINT trials_customer_id_fkey FOREIGN KEY (customer_id) REFERENCES public.customers(id);
\unrestrict gPbaq5kUEfzAivj3eNNec5hS3IFEaux6eRRIWCFGBiVocIgh3FXmlatNU22zjpD
```
