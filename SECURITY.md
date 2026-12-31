# DJHSS Portal Security Overview

## Active Protections Implemented
- **Salted SHA-256 Password Hashing** (`core-db.js`): Uses Web Crypto API (`crypto.subtle.digest('SHA-256', ...)`) with a unique 16-byte random salt per user (`sha256$<salt>$<hash>`). Legacy plaintext passwords are automatically upgraded on first successful login.
- **Brute-Force Rate Limiting**: Locks login attempts for 30 seconds after 5 consecutive failures.
- **Session Expiration**: Auto-expires staff/admin sessions after 8 hours and parent sessions after 2 hours; clears all session state on sign-out.
- **No Hardcoded Teacher Backdoor**: Removed the default `teacher` / `teacher` fallback credential.
- **Role-Based Access Control (RBAC)**:
  - `super_admin` (`admin`) exclusively manages other Admin accounts (`Principal`, `Correspondent`, etc.).
  - All school-wide reports (`All Reports`, `Teacher Audit`, `Section Matrix`, `Exam Comparison`, `Top Rankers`, `Mark Range Finder`) are blocked for non-admin accounts.
  - Teachers only see their own Class Report (if Class Teacher) and assigned Subject Report(s).
  - Parents can only view **their own child's marks** after explicit Class Teacher or Admin approval (`parentViewApproved === true`).
- **XSS & Browser Hardening**:
  - `DJHSS.escapeHtml()` sanitizes print report titles/subtitles and untrusted text.
  - `X-Content-Type-Options: nosniff` and `referrer: strict-origin-when-cross-origin` meta headers on every HTML page.
  - `rel="noopener noreferrer"` on all external `target="_blank"` links (prevents reverse-tabnabbing).
- **Hardened Firebase RTDB Rules (`database.rules.json`)**:
  - Deny-by-default root (`".read": false, ".write": false`).
  - Schema `.validate` rules on academic years, users, teachers, students, subjects, and audit logs.
  - `audit_logs` and `supportRequests` are **append-only** (no editing or deletion of history).
  - `users/admin` is locked against deletion, deactivation, or downgrade from `super_admin`.
  - Closed/Archived `marks_ledger/$yearId` and `teacher_assignments/$yearId` are immutable.
- **Secrets Exclusion**: `.gitignore` blocks `.env*`, `*.pem`, `*.key`, `*service-account*.json`, backups, and spreadsheets.

## Recommended Next Step for Full Zero-Trust Database Security
Because Firebase Realtime Database security rules only have cryptographic identity when users sign in through **Firebase Authentication**, the strongest possible server-enforced upgrade is:
1. Migrate all admin/teacher logins to **Firebase Auth** (Email/Password) and assign `role` via **Admin SDK Custom Claims** (`super_admin`, `admin`, `teacher`).
2. Enable **Firebase App Check** (reCAPTCHA Enterprise) in the Firebase Console so only your official domain can call the database.
3. Update `database.rules.json` to require `auth != null` on reads/writes and enforce role checks (`auth.token.role === 'admin' || auth.token.role === 'super_admin'`).
4. Restrict the **Firebase Web API Key** in Google Cloud Console → *Credentials* by **HTTP referrer** (your exact hosted domain only).
