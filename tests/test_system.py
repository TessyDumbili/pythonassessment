"""Tests for authentication, STRIDE controls, and case operations."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

# Provide safe test-only values
os.environ.setdefault("SECRET_KEY", "test-secret-key-that-is-long-enough-123456")
os.environ.setdefault(
    "INITIAL_ADMIN_SETUP_SECRET",
    "test-bootstrap-secret-that-is-long-enough-123456",
)
os.environ.setdefault(
    "FIELD_ENCRYPTION_KEY",
    Fernet.generate_key().decode("ascii"),
)

from werkzeug.security import generate_password_hash

from app import create_app
from app.db import get_db, init_db


class StudentSupportTests(unittest.TestCase):
    #Runs each test against a fresh temporary database.

    def setUp(self):
        self.app = create_app()
        self.temp_directory = tempfile.TemporaryDirectory(
            dir=self.app.instance_path
        )

        # Keep the test database inside the app's configured instance folder.
        self.app.instance_path = self.temp_directory.name
        self.app.config.update(
            TESTING=True,
            WTF_CSRF_ENABLED=False,
            DATABASE_PATH=str(
                Path(self.temp_directory.name) / "test_support.db"
            ),
            SECRET_KEY="test-secret-key-that-is-long-enough-123456",
            INITIAL_ADMIN_SETUP_SECRET=(
                "test-bootstrap-secret-that-is-long-enough-123456"
            ),
            FIELD_ENCRYPTION_KEY=os.environ["FIELD_ENCRYPTION_KEY"],
        )

        # Create the schema in the temporary database.
        with self.app.app_context():
            init_db()

        self.client = self.app.test_client()
        self.admin_id = self.create_user(
            "admin@example.test",
            "administrator",
            initial_admin=True,
        )

    def tearDown(self):
        self.temp_directory.cleanup()

    def create_user(
        self,
        email,
        role,
        password="Correct-Horse-Battery-2026!",
        approval_status="approved",
        initial_admin=False,
    ):
        """Add a test account with the fields required by the schema."""
        with self.app.app_context():
            connection = get_db()

            if role == "staff" and approval_status == "approved":
                approved_by = self.admin_id
                approved_at = "2026-01-01 12:00:00"
            else:
                approved_by = None
                approved_at = None

            cursor = connection.execute(
                """
                INSERT INTO users (
                    full_name,
                    email,
                    password_hash,
                    role,
                    approval_status,
                    is_initial_admin,
                    approved_by,
                    approved_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    email.split("@")[0].title(),
                    email,
                    generate_password_hash(password, method="scrypt"),
                    role,
                    approval_status,
                    int(initial_admin),
                    approved_by,
                    approved_at,
                ),
            )
            user_id = cursor.lastrowid

            if initial_admin:
                connection.execute(
                    """
                    INSERT INTO administrator_bootstrap
                    (id, initial_admin_id)
                    VALUES (1, ?)
                    """,
                    (user_id,),
                )

            return user_id

    def sign_in(self, email, password="Correct-Horse-Battery-2026!"):
        """Sign in through the real login route."""
        return self.client.post(
            "/login",
            data={"email": email, "password": password},
        )

    def create_case(self, student_id):
        """Create a valid case through the case service."""
        from app.services.case_service import create_student_case

        with self.app.app_context():
            case_id, errors = create_student_case(
                student_id,
                "Academic Support",
                "Test subject",
                "Test description for the support request.",
            )

        self.assertEqual(errors, {})
        self.assertIsNotNone(case_id)
        return case_id

    def test_public_pages_render(self):
        """The homepage and public account pages should load."""
        for path in (
            "/",
            "/login",
            "/register/student",
            "/register/staff",
        ):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)

    def test_password_reset_page_renders_for_invalid_token(self):
        """The reset form should render and explain an invalid token."""
        response = self.client.get("/reset-password/not-a-valid-token")
        self.assertEqual(response.status_code, 200)

    def test_registration_cannot_choose_an_admin_role(self):
        """A browser-supplied role must not control the account role."""
        response = self.client.post(
            "/register/student",
            data={
                "full_name": "Test Student",
                "email": "student@example.test",
                "password": "Correct-Horse-Battery-2026!",
                "confirm_password": "Correct-Horse-Battery-2026!",
                "role": "administrator",
            },
        )

        self.assertEqual(response.status_code, 302)

        with self.app.app_context():
            row = get_db().execute(
                "SELECT role, password_hash FROM users WHERE email = ?",
                ("student@example.test",),
            ).fetchone()

        self.assertEqual(row["role"], "student")
        self.assertNotEqual(
            row["password_hash"],
            "Correct-Horse-Battery-2026!",
        )

    def test_pending_staff_cannot_sign_in(self):
        """A pending staff account must not authenticate."""
        self.create_user(
            "pending@example.test",
            "staff",
            approval_status="pending",
        )

        response = self.sign_in("pending@example.test")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"sign in", response.data.lower())

    def test_five_failed_logins_lock_the_account(self):
        """Five failures should prevent a subsequent correct login."""
        self.create_user("student@example.test", "student")

        for _ in range(5):
            response = self.sign_in(
                "student@example.test",
                password="Wrong-password-2026!",
            )
            self.assertEqual(response.status_code, 200)

        response = self.sign_in("student@example.test")
        self.assertEqual(response.status_code, 200)

    def test_missing_csrf_token_is_rejected(self):
        """State-changing forms must require a CSRF token."""
        self.app.config["WTF_CSRF_ENABLED"] = True

        response = self.client.post(
            "/login",
            data={
                "email": "student@example.test",
                "password": "anything",
            },
        )

        self.assertEqual(response.status_code, 400)

    def test_student_is_denied_admin_access(self):
        """A student cannot access administrator functions."""
        self.create_user("student@example.test", "student")
        self.sign_in("student@example.test")

        response = self.client.get("/admin/dashboard")

        self.assertEqual(response.status_code, 403)

    def test_student_can_create_and_read_their_case(self):
        """A student can create a case and view their own case."""
        student_id = self.create_user("student@example.test", "student")
        self.sign_in("student@example.test")

        response = self.client.post(
            "/student/cases/new",
            data={
                "category": "Academic Support",
                "subject": "Help with coursework",
                "description": "I need help understanding an assignment.",
            },
        )

        self.assertEqual(response.status_code, 302)

        with self.app.app_context():
            row = get_db().execute(
                "SELECT id, student_id, status FROM support_cases"
            ).fetchone()

        self.assertIsNotNone(row)
        self.assertEqual(row["student_id"], student_id)
        self.assertEqual(row["status"], "New")

        response = self.client.get(f"/student/cases/{row['id']}")
        self.assertEqual(response.status_code, 200)

    def test_student_cannot_read_another_students_case(self):
        """Changing a case ID in the URL must not expose another student's case."""
        owner_id = self.create_user("owner@example.test", "student")
        self.create_user("other@example.test", "student")
        case_id = self.create_case(owner_id)

        self.sign_in("other@example.test")

        response = self.client.get(f"/student/cases/{case_id}")

        self.assertEqual(response.status_code, 404)

    def test_legacy_case_text_migration_is_unchanged(self):
        """Existing plaintext case text is encrypted without losing readability."""
        student_id = self.create_user("student@example.test", "student")
        case_id = self.create_case(student_id)

        with self.app.app_context():
            get_db().execute(
                "UPDATE support_cases SET description = ? WHERE id = ?",
                ("Legacy plaintext description.", case_id),
            )

            from app.services.field_encryption import migrate_sensitive_fields
            from app.services.case_service import get_student_case

            self.assertEqual(migrate_sensitive_fields(), 1)

            stored_value = get_db().execute(
                "SELECT description FROM support_cases WHERE id = ?",
                (case_id,),
            ).fetchone()["description"]
            self.assertTrue(stored_value.startswith("fernet:v1:"))
            self.assertEqual(
                get_student_case(student_id, case_id)["description"],
                "Legacy plaintext description.",
            )
            self.assertEqual(migrate_sensitive_fields(), 0)

    def test_maximum_length_encrypted_text_fits_database(self):
        """Maximum supported Unicode case text and notes remain storable."""
        student_id = self.create_user("student@example.test", "student")
        staff_id = self.create_user(
            "staff@example.test",
            "staff",
            approval_status="approved",
        )
        long_text = "é" * 5000

        from app.services.case_service import (
            add_internal_note,
            create_student_case,
            get_internal_notes,
            get_student_case,
        )

        with self.app.app_context():
            case_id, errors = create_student_case(
                student_id,
                "Wellbeing",
                "Long text case",
                long_text,
            )
            self.assertEqual(errors, {})
            get_db().execute(
                """
                INSERT INTO case_assignments
                (case_id, staff_id, assigned_by)
                VALUES (?, ?, ?)
                """,
                (case_id, staff_id, self.admin_id),
            )
            self.assertTrue(add_internal_note(staff_id, case_id, long_text))

            stored_case = get_db().execute(
                "SELECT description FROM support_cases WHERE id = ?",
                (case_id,),
            ).fetchone()["description"]
            stored_note = get_db().execute(
                "SELECT note_text FROM internal_notes WHERE case_id = ?",
                (case_id,),
            ).fetchone()["note_text"]

            self.assertLessEqual(len(stored_case), 30000)
            self.assertLessEqual(len(stored_note), 30000)
            self.assertEqual(
                get_student_case(student_id, case_id)["description"],
                long_text,
            )
            self.assertEqual(
                get_internal_notes(staff_id, case_id)[0]["note_text"],
                long_text,
            )

    def test_assigned_staff_can_update_status_and_add_note(self):
        """Assigned staff can update a case and add an internal note."""
        student_id = self.create_user("student@example.test", "student")
        staff_id = self.create_user(
            "staff@example.test",
            "staff",
            approval_status="approved",
        )
        case_id = self.create_case(student_id)

        with self.app.app_context():
            get_db().execute(
                """
                INSERT INTO case_assignments
                (case_id, staff_id, assigned_by)
                VALUES (?, ?, ?)
                """,
                (case_id, staff_id, self.admin_id),
            )

        self.sign_in("staff@example.test")

        response = self.client.post(
            f"/staff/cases/{case_id}",
            data={"action": "update_status", "status": "In Progress"},
        )
        self.assertEqual(response.status_code, 302)

        response = self.client.post(
            f"/staff/cases/{case_id}",
            data={
                "action": "add_note",
                "note_text": "Private staff note for testing.",
            },
        )
        self.assertEqual(response.status_code, 302)

        with self.app.app_context():
            case = get_db().execute(
                "SELECT status, description FROM support_cases WHERE id = ?",
                (case_id,),
            ).fetchone()
            note = get_db().execute(
                "SELECT note_text, author_id FROM internal_notes WHERE case_id = ?",
                (case_id,),
            ).fetchone()

        self.assertEqual(case["status"], "In Progress")
        self.assertTrue(note["note_text"].startswith("fernet:v1:"))
        self.assertEqual(note["author_id"], staff_id)
        self.assertTrue(case["description"].startswith("fernet:v1:"))

        from app.services.case_service import (
            get_assigned_case,
            get_internal_notes,
            get_student_case,
        )

        with self.app.app_context():
            self.assertEqual(
                get_assigned_case(staff_id, case_id)["description"],
                "Test description for the support request.",
            )
            self.assertEqual(
                get_student_case(student_id, case_id)["description"],
                "Test description for the support request.",
            )
            self.assertEqual(
                get_internal_notes(staff_id, case_id)[0]["note_text"],
                "Private staff note for testing.",
            )

        # Confirm the student-facing case page does not show staff-only notes.
        self.client.post("/logout")
        self.sign_in("student@example.test")
        response = self.client.get(f"/student/cases/{case_id}")
        self.assertNotIn(b"Private staff note for testing.", response.data)

    def test_expired_idle_session_requires_sign_in(self):
        """An expired idle session must be cleared."""
        self.create_user("student@example.test", "student")
        self.sign_in("student@example.test")

        with self.client.session_transaction() as user_session:
            user_session["login_at"] = 1
            user_session["last_activity"] = 1

        # Simulate a request after the configured idle limit has passed.
        with patch("app.security.sessions.current_timestamp", return_value=2000):
            response = self.client.get("/student/dashboard")

        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])


    def test_student_can_delete_own_case_and_related_records(self):
        """Deleting a case also removes its notes and assignments."""
        student_id = self.create_user("student@example.test", "student")
        staff_id = self.create_user(
            "staff@example.test",
            "staff",
            approval_status="approved",
        )
        case_id = self.create_case(student_id)

        with self.app.app_context():
            get_db().execute(
                """
                INSERT INTO case_assignments
                (case_id, staff_id, assigned_by)
                VALUES (?, ?, ?)
                """,
                (case_id, staff_id, self.admin_id),
            )
            get_db().execute(
                """
                INSERT INTO internal_notes (case_id, author_id, note_text)
                VALUES (?, ?, ?)
                """,
                (case_id, staff_id, "Test note to be deleted."),
            )

        self.sign_in("student@example.test")
        response = self.client.post(
            f"/student/cases/{case_id}/delete"
        )

        self.assertEqual(response.status_code, 302)

        with self.app.app_context():
            connection = get_db()
            self.assertIsNone(connection.execute(
                "SELECT id FROM support_cases WHERE id = ?",
                (case_id,),
            ).fetchone())
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) FROM internal_notes WHERE case_id = ?",
                (case_id,),
            ).fetchone()[0], 0)
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) FROM case_assignments WHERE case_id = ?",
                (case_id,),
            ).fetchone()[0], 0)
            self.assertIsNotNone(connection.execute(
                """
                SELECT id FROM audit_events
                WHERE action = 'case_deleted'
                  AND actor_id = ?
                  AND target_id = ?
                """,
                (student_id, case_id),
            ).fetchone())


    def test_student_cannot_delete_another_students_case(self):
        """A student cannot delete a case owned by someone else."""
        owner_id = self.create_user("owner@example.test", "student")
        self.create_user("other@example.test", "student")
        case_id = self.create_case(owner_id)

        self.sign_in("other@example.test")
        response = self.client.post(
            f"/student/cases/{case_id}/delete"
        )

        self.assertEqual(response.status_code, 404)

        with self.app.app_context():
            self.assertIsNotNone(get_db().execute(
                "SELECT id FROM support_cases WHERE id = ?",
                (case_id,),
            ).fetchone())


    def test_administrator_can_delete_a_case(self):
        """An administrator can delete a case using the admin route."""
        student_id = self.create_user("student@example.test", "student")
        case_id = self.create_case(student_id)

        self.sign_in("admin@example.test")
        response = self.client.post(
            f"/admin/cases/{case_id}/delete",
            data={"confirm_delete": "yes"},
        )

        self.assertEqual(response.status_code, 302)

        with self.app.app_context():
            connection = get_db()
            self.assertIsNone(connection.execute(
                "SELECT id FROM support_cases WHERE id = ?",
                (case_id,),
            ).fetchone())
            self.assertIsNotNone(connection.execute(
                """
                SELECT id FROM audit_events
                WHERE action = 'case_deleted'
                  AND actor_id = ?
                  AND target_id = ?
                """,
                (self.admin_id, case_id),
            ).fetchone())


    def test_student_can_request_account_deletion_and_admin_can_approve(self):
        """Admin approval anonymises the student and prevents future login."""
        student_id = self.create_user("student@example.test", "student")

        self.sign_in("student@example.test")
        response = self.client.post(
            "/student/account",
            data={"confirm_deletion": "yes"},
        )
        self.assertEqual(response.status_code, 302)

        with self.app.app_context():
            deletion_request = get_db().execute(
                """
                SELECT id FROM account_deletion_requests
                WHERE user_id = ? AND status = 'pending'
                """,
                (student_id,),
            ).fetchone()

        self.assertIsNotNone(deletion_request)

        self.client.post("/logout")
        self.sign_in("admin@example.test")
        response = self.client.post(
            "/admin/account-deletion-requests",
            data={
                "request_id": deletion_request["id"],
                "decision": "approved",
            },
        )
        self.assertEqual(response.status_code, 302)

        with self.app.app_context():
            connection = get_db()
            user = connection.execute(
                "SELECT full_name, email FROM users WHERE id = ?",
                (student_id,),
            ).fetchone()
            request_row = connection.execute(
                """
                SELECT status FROM account_deletion_requests
                WHERE id = ?
                """,
                (deletion_request["id"],),
            ).fetchone()

            self.assertEqual(user["full_name"], f"Deleted account #{student_id}")
            self.assertEqual(user["email"], f"deleted-{student_id}@invalid.local")
            self.assertEqual(request_row["status"], "approved")

            from app.services.auth_service import get_active_user
            self.assertIsNone(get_active_user(student_id))


if __name__ == "__main__":
    unittest.main()