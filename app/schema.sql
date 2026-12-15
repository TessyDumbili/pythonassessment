

PRAGMA foreign_keys = ON;


-- USERS

CREATE TABLE IF NOT EXISTS users (

    id INTEGER PRIMARY KEY AUTOINCREMENT,

    full_name TEXT NOT NULL
        CHECK (
            length(trim(full_name)) BETWEEN 1 AND 150
        ),

    email TEXT NOT NULL COLLATE NOCASE UNIQUE
        CHECK (
            length(trim(email)) BETWEEN 3 AND 254
            AND email = trim(email)
        ),

    password_hash TEXT NOT NULL
        CHECK (
            length(password_hash) > 0
        ),

    role TEXT NOT NULL
        CHECK (
            role IN (
                'student',
                'staff',
                'administrator'
            )
        ),

    approval_status TEXT NOT NULL
        CHECK (
            approval_status IN (
                'pending',
                'approved',
                'rejected'
            )
        ),

    is_initial_admin INTEGER NOT NULL DEFAULT 0
        CHECK (
            is_initial_admin IN (0, 1)
        ),

    approved_by INTEGER,

    approved_at TEXT,

    created_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (approved_by)
        REFERENCES users(id)
        ON DELETE RESTRICT,

    CHECK (
        (
            role = 'student'
            AND approval_status = 'approved'
            AND is_initial_admin = 0
        )
        OR
        (
            role = 'staff'
            AND is_initial_admin = 0
        )
        OR
        (
            role = 'administrator'
            AND approval_status = 'approved'
        )
    ),

    CHECK (
        is_initial_admin = 0
        OR role = 'administrator'
    ),

    CHECK (
        (
            approval_status = 'pending'
            AND approved_by IS NULL
            AND approved_at IS NULL
        )
        OR
        (
            approval_status = 'approved'
            AND (
                (
                    role = 'student'
                    AND approved_by IS NULL
                    AND approved_at IS NULL
                )
                OR
                (
                    approved_by IS NOT NULL
                    AND approved_at IS NOT NULL
                )
                OR
                (
                    is_initial_admin = 1
                    AND approved_by IS NULL
                    AND approved_at IS NULL
                )
            )
        )
        OR
        (
            approval_status = 'rejected'
            AND approved_by IS NOT NULL
            AND approved_at IS NOT NULL
        )
    )

);


CREATE UNIQUE INDEX IF NOT EXISTS
    idx_one_initial_admin
ON users(is_initial_admin)
WHERE is_initial_admin = 1;


CREATE INDEX IF NOT EXISTS
    idx_users_role_approval
ON users(role, approval_status);


-- SUPPORT CASES

CREATE TABLE IF NOT EXISTS support_cases (

    id INTEGER PRIMARY KEY AUTOINCREMENT,

    student_id INTEGER NOT NULL,

    category TEXT NOT NULL
        CHECK (
            length(trim(category)) BETWEEN 1 AND 100
        ),

    subject TEXT NOT NULL
        CHECK (
            length(trim(subject)) BETWEEN 1 AND 200
        ),

    description TEXT NOT NULL
        CHECK (
            length(trim(description)) BETWEEN 1 AND 30000
        ),

    status TEXT NOT NULL DEFAULT 'New'
        CHECK (
            status IN (
                'New',
                'In Progress',
                'Awaiting Student',
                'Closed'
            )
        ),

    created_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    updated_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    closed_at TEXT,

    FOREIGN KEY (student_id)
        REFERENCES users(id)
        ON DELETE RESTRICT,

    CHECK (
        (
            status = 'Closed'
            AND closed_at IS NOT NULL
        )
        OR
        (
            status != 'Closed'
            AND closed_at IS NULL
        )
    )

);


CREATE INDEX IF NOT EXISTS
    idx_cases_student
ON support_cases(student_id);


CREATE INDEX IF NOT EXISTS
    idx_cases_status
ON support_cases(status);


-- CASE ASSIGNMENTS

CREATE TABLE IF NOT EXISTS case_assignments (

    id INTEGER PRIMARY KEY AUTOINCREMENT,

    case_id INTEGER NOT NULL,

    staff_id INTEGER NOT NULL,

    assigned_by INTEGER NOT NULL,

    assigned_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    ended_at TEXT,

    ended_by INTEGER,

    FOREIGN KEY (case_id)
        REFERENCES support_cases(id)
        ON DELETE RESTRICT,

    FOREIGN KEY (staff_id)
        REFERENCES users(id)
        ON DELETE RESTRICT,

    FOREIGN KEY (assigned_by)
        REFERENCES users(id)
        ON DELETE RESTRICT,

    FOREIGN KEY (ended_by)
        REFERENCES users(id)
        ON DELETE RESTRICT,

    CHECK (
        (
            ended_at IS NULL
            AND ended_by IS NULL
        )
        OR
        (
            ended_at IS NOT NULL
            AND ended_by IS NOT NULL
        )
    )

);


CREATE UNIQUE INDEX IF NOT EXISTS
    idx_active_case_assignment
ON case_assignments(case_id)
WHERE ended_at IS NULL;


CREATE INDEX IF NOT EXISTS
    idx_assignments_staff
ON case_assignments(staff_id, ended_at);



-- INTERNAL STAFF NOTES

CREATE TABLE IF NOT EXISTS internal_notes (

    id INTEGER PRIMARY KEY AUTOINCREMENT,

    case_id INTEGER NOT NULL,

    author_id INTEGER NOT NULL,

    note_text TEXT NOT NULL
        CHECK (
            length(trim(note_text)) BETWEEN 1 AND 30000
        ),

    created_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (case_id)
        REFERENCES support_cases(id)
        ON DELETE RESTRICT,

    FOREIGN KEY (author_id)
        REFERENCES users(id)
        ON DELETE RESTRICT

);


CREATE INDEX IF NOT EXISTS
    idx_notes_case
ON internal_notes(case_id);



-- AUDIT EVENTS

CREATE TABLE IF NOT EXISTS audit_events (

    id INTEGER PRIMARY KEY AUTOINCREMENT,

    actor_id INTEGER,

    action TEXT NOT NULL
        CHECK (
            length(trim(action)) BETWEEN 1 AND 100
        ),

    target_type TEXT NOT NULL
        CHECK (
            target_type IN (
                'user',
                'case',
                'assignment',
                'authentication',
                'password_reset'
            )
        ),

    target_id INTEGER,

    details TEXT,

    created_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (actor_id)
        REFERENCES users(id)
        ON DELETE RESTRICT

);


CREATE INDEX IF NOT EXISTS
    idx_audit_actor
ON audit_events(actor_id);


CREATE INDEX IF NOT EXISTS
    idx_audit_created
ON audit_events(created_at);


-- LOGIN ATTEMPTS AND LOCKOUTS

CREATE TABLE IF NOT EXISTS login_attempts (

    email TEXT PRIMARY KEY COLLATE NOCASE,

    failed_attempts INTEGER NOT NULL DEFAULT 0
        CHECK (
            failed_attempts >= 0
        ),

    last_failed_at TEXT,

    locked_until TEXT

);



-- PASSWORD RESET TOKENS


CREATE TABLE IF NOT EXISTS password_reset_tokens (

    id INTEGER PRIMARY KEY AUTOINCREMENT,

    user_id INTEGER NOT NULL,

    token_hash TEXT NOT NULL UNIQUE,

    created_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    expires_at TEXT NOT NULL,

    used_at TEXT,

    FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE RESTRICT,

    CHECK (
        length(token_hash) = 64
    )

);


CREATE INDEX IF NOT EXISTS
    idx_reset_tokens_user
ON password_reset_tokens(user_id);


-- ACCOUNT DELETION REQUESTS

CREATE TABLE IF NOT EXISTS account_deletion_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'rejected')),
    requested_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    reviewed_by INTEGER,
    reviewed_at TEXT,

    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE RESTRICT,
    FOREIGN KEY (reviewed_by) REFERENCES users(id) ON DELETE RESTRICT,

    CHECK (
        (status = 'pending' AND reviewed_by IS NULL AND reviewed_at IS NULL)
        OR
        (status IN ('approved', 'rejected')
            AND reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_one_pending_deletion_request
ON account_deletion_requests(user_id)
WHERE status = 'pending';


-- INITIAL ADMINISTRATOR BOOTSTRAP


CREATE TABLE IF NOT EXISTS administrator_bootstrap (

    id INTEGER PRIMARY KEY
        CHECK (id = 1),

    initial_admin_id INTEGER NOT NULL UNIQUE,

    completed_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (initial_admin_id)
        REFERENCES users(id)
        ON DELETE RESTRICT

);


-- ==========================================
-- PROTECT INITIAL ADMINISTRATOR IDENTITY
-- ==========================================

CREATE TRIGGER IF NOT EXISTS
    prevent_initial_admin_identity_change

BEFORE UPDATE OF role, is_initial_admin
ON users

WHEN OLD.is_initial_admin = 1
AND (
    NEW.is_initial_admin != 1
    OR NEW.role != 'administrator'
)

BEGIN

    SELECT RAISE(
        ABORT,
        'Initial administrator identity cannot be changed'
    );

END;


CREATE TRIGGER IF NOT EXISTS
    prevent_initial_admin_deletion

BEFORE DELETE ON users

WHEN OLD.is_initial_admin = 1

BEGIN

    SELECT RAISE(
        ABORT,
        'Initial administrator cannot be deleted'
    );

END;


CREATE TRIGGER IF NOT EXISTS
    prevent_bootstrap_record_deletion

BEFORE DELETE ON administrator_bootstrap

BEGIN

    SELECT RAISE(
        ABORT,
        'Administrator bootstrap record cannot be deleted'
    );

END;


CREATE TRIGGER IF NOT EXISTS
    prevent_bootstrap_record_update

BEFORE UPDATE ON administrator_bootstrap

BEGIN

    SELECT RAISE(
        ABORT,
        'Administrator bootstrap record cannot be modified'
    );

END;