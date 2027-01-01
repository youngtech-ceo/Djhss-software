/**
 * DJHSS SCHOOL MANAGEMENT SYSTEM — CORE DATABASE & BUSINESS LOGIC SERVICE
 * Compliant with School Mark Analysis & Academic Management System SRS (Pages 2–8)
 * 
 * Manages:
 * - Multi-Academic-Year Scoping (Draft, Active, Closed, Archived)
 * - Firebase Authentication & Role-Based Access (Super Admin, Admin, Teacher, Class Teacher)
 * - Student Master & Yearly Enrolments (Admission No, TC/Withdrawal, Historical Preserves)
 * - Teacher Master & Yearly Class/Subject Assignments (Multi-workload, Class Teacher role)
 * - School Structure (Classes, Sections, Reusable Subjects Master)
 * - Student Promotion Engine (Preview -> Confirm, Idempotent, TC Exclusion, Alumni Archiving)
 * - Exam Definitions & Scoped Mark Ledger
 * - Audit Trail Logging
 * - Backward-Compatible Migration from legacy studentsname.js & teachersname.js & backup files
 */

(function (window) {
  'use strict';

  // Standard Default Subjects
  const DEFAULT_SUBJECTS = [
    { code: 'TAM', name: 'TAMIL', maxMarks: 100, passMarks: 35 },
    { code: 'ENG', name: 'ENGLISH', maxMarks: 100, passMarks: 35 },
    { code: 'MAT', name: 'MATHS', maxMarks: 100, passMarks: 35 },
    { code: 'SCI', name: 'SCIENCE', maxMarks: 100, passMarks: 35 },
    { code: 'SOC', name: 'SOCIAL SCIENCE', maxMarks: 100, passMarks: 35 },
    { code: 'PHY', name: 'PHYSICS', maxMarks: 100, passMarks: 35 },
    { code: 'CHE', name: 'CHEMISTRY', maxMarks: 100, passMarks: 35 },
    { code: 'BIO', name: 'BIOLOGY', maxMarks: 100, passMarks: 35 },
    { code: 'CSC', name: 'COMPUTER_SCIENCE', maxMarks: 100, passMarks: 35 },
    { code: 'COM', name: 'COMMERCE', maxMarks: 100, passMarks: 35 },
    { code: 'ACC', name: 'ACCOUNTS', maxMarks: 100, passMarks: 35 },
    { code: 'ECO', name: 'ECONOMICS', maxMarks: 100, passMarks: 35 },
    { code: 'HIS', name: 'HISTORY', maxMarks: 100, passMarks: 35 },
    { code: 'CAP', name: 'COMPUTER_APPLICATION', maxMarks: 100, passMarks: 35 },
    { code: 'AGR', name: 'AGRI', maxMarks: 100, passMarks: 35 },
    { code: 'AGP', name: 'AGRI_PRACTICAL', maxMarks: 100, passMarks: 35 },
    { code: 'EMP', name: 'EMPS', maxMarks: 100, passMarks: 35 }
  ];

  const DEFAULT_EXAMS = [
    '1st-Midterm',
    'QUATERLY',
    '2nd Midterm',
    'HALFYEARLY',
    'REVISION-1',
    'REVISION-2',
    'REVISION-3',
    'ANNUAL EXAM',
    'TEST1',
    'TEST2',
    'TEST3'
  ];

  const DJHSS = {
    auth: null,
    db: null,
    currentUser: null,
    activeAcademicYear: null,

    // Initialize the Core Engine with Firebase instance
    init: function () {
      if (typeof firebase === 'undefined') {
        console.error('Firebase SDK not loaded.');
        return Promise.reject(new Error('Firebase SDK not loaded.'));
      }

      const firebaseConfig = {
        apiKey: "AIzaSyCeQ5M9dqhud_0WSD7P_Lry_jRTMY7ACws",
        authDomain: "webpage-f7c87.firebaseapp.com",
        databaseURL: "https://webpage-f7c87-default-rtdb.firebaseio.com",
        projectId: "webpage-f7c87",
        storageBucket: "webpage-f7c87.firebasestorage.app",
        messagingSenderId: "270449608332",
        appId: "1:270449608332:web:9da8a5339080801025dda9",
        measurementId: "G-7N6TQNJN5H"
      };

      if (!firebase.apps.length) {
        firebase.initializeApp(firebaseConfig);
      }

      this.db = firebase.database();
      if (firebase.auth) {
        this.auth = firebase.auth();
      }

      // Check Session Cache
      const cachedUser = sessionStorage.getItem('djhss_user');
      if (cachedUser) {
        try {
          this.currentUser = JSON.parse(cachedUser);
        } catch (e) {
          this.currentUser = null;
        }
      }

      return this.ensureInitialStructure();
    },

    // =========================================================================
    // 1. AUTHENTICATION & ROLE-BASED ACCESS
    // =========================================================================

    /**
     * Authenticate user with Firebase Auth or fallback RTDB users table
     */
    login: function (identifier, password) {
      const self = this;
      identifier = identifier.trim().toLowerCase();

      return new Promise((resolve, reject) => {
        // Attempt Firebase Auth if email format
        if (self.auth && identifier.includes('@')) {
          self.auth.signInWithEmailAndPassword(identifier, password)
            .then(userCred => {
              const uid = userCred.user.uid;
              self.db.ref('users/' + uid).once('value').then(snapshot => {
                let userProfile = snapshot.val();
                if (!userProfile) {
                  // Fallback for email login
                  userProfile = {
                    uid: uid,
                    email: identifier,
                    displayName: userCred.user.displayName || identifier.split('@')[0],
                    role: 'teacher',
                    isActive: true
                  };
                  self.db.ref('users/' + uid).set(userProfile);
                }

                if (!userProfile.isActive) {
                  reject(new Error('Your account has been deactivated. Please contact the administrator.'));
                  return;
                }

                self.currentUser = userProfile;
                sessionStorage.setItem('djhss_user', JSON.stringify(userProfile));
                sessionStorage.setItem('loggedIn', 'true');
                self.logAudit('USER_LOGIN', 'users', uid, { method: 'firebase_auth' });
                resolve(userProfile);
              });
            })
            .catch(err => {
              // Try username fallback in RTDB
              self.loginWithUsername(identifier, password).then(resolve).catch(() => reject(err));
            });
        } else {
          self.loginWithUsername(identifier, password).then(resolve).catch(reject);
        }
      });
    },

    // =========================================================================
    // 0. SECURITY UTILITIES (XSS ESCAPE, SALTED SHA-256 HASH, RATE LIMIT)
    // =========================================================================

    escapeHtml: function (str) {
      return String(str === undefined || str === null ? '' : str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    },

    _bytesToHex: function (bytes) {
      return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
    },

    _generateSalt: function () {
      const buf = new Uint8Array(16);
      if (window.crypto && window.crypto.getRandomValues) {
        window.crypto.getRandomValues(buf);
      } else {
        for (let i = 0; i < 16; i++) buf[i] = Math.floor(Math.random() * 256);
      }
      return this._bytesToHex(buf);
    },

    hashPassword: async function (plain, salt) {
      const s = salt || this._generateSalt();
      const input = s + ':' + String(plain || '');
      if (window.crypto && window.crypto.subtle) {
        const data = new TextEncoder().encode(input);
        const digest = await window.crypto.subtle.digest('SHA-256', data);
        return 'sha256$' + s + '$' + this._bytesToHex(new Uint8Array(digest));
      }
      // Fallback only for insecure non-HTTPS legacy origins
      return String(plain || '');
    },

    verifyPassword: async function (plain, stored) {
      const storedStr = String(stored || '');
      const plainStr = String(plain || '');
      if (!storedStr) return false;
      if (storedStr.startsWith('sha256$')) {
        const parts = storedStr.split('$');
        if (parts.length !== 3) return false;
        const computed = await this.hashPassword(plainStr, parts[1]);
        // Constant-time-style comparison
        if (computed.length !== storedStr.length) return false;
        let diff = 0;
        for (let i = 0; i < computed.length; i++) diff |= computed.charCodeAt(i) ^ storedStr.charCodeAt(i);
        return diff === 0;
      }
      return storedStr === plainStr;
    },

    _checkLoginRateLimit: function () {
      try {
        const lockUntil = parseInt(sessionStorage.getItem('djhss_lock_until') || '0', 10);
        if (lockUntil && Date.now() < lockUntil) {
          const secs = Math.ceil((lockUntil - Date.now()) / 1000);
          return `Too many failed attempts. Please wait ${secs} seconds and try again.`;
        }
      } catch (e) {}
      return null;
    },

    _recordLoginFailure: function () {
      try {
        const count = parseInt(sessionStorage.getItem('djhss_login_fails') || '0', 10) + 1;
        sessionStorage.setItem('djhss_login_fails', String(count));
        if (count >= 5) {
          sessionStorage.setItem('djhss_lock_until', String(Date.now() + 30000));
          sessionStorage.setItem('djhss_login_fails', '0');
        }
      } catch (e) {}
    },

    _clearLoginFailures: function () {
      try {
        sessionStorage.removeItem('djhss_login_fails');
        sessionStorage.removeItem('djhss_lock_until');
      } catch (e) {}
    },

    _setSession: function (profile) {
      this.currentUser = profile;
      sessionStorage.setItem('djhss_user', JSON.stringify(profile));
      sessionStorage.setItem('loggedIn', 'true');
      sessionStorage.setItem('djhss_login_at', String(Date.now()));
    },

    /**
     * Auto-update copyright range (2024–<currentYear>) on every page
     */
    updateCopyrightYears: function () {
      const startYear = 2024;
      const curYear = new Date().getFullYear();
      const range = curYear > startYear ? (startYear + '\u2013' + curYear) : String(startYear);
      document.querySelectorAll('.djhss-copyright-year').forEach(el => {
        el.textContent = range;
      });
      document.querySelectorAll('footer').forEach(f => {
        if (!f.querySelector('.djhss-copyright-year') && /20\d{2}\s*[-–]\s*20\d{2}/.test(f.textContent || '')) {
          f.innerHTML = f.innerHTML.replace(/20\d{2}\s*[–-]\s*20\d{2}/g, range);
        }
      });
    },

    /**
     * Username login checking users/{username} (supports salted SHA-256 + auto-migration)
     */
    loginWithUsername: function (username, password) {
      const self = this;
      username = (username || '').trim().toLowerCase();
      password = (password || '').trim();

      return new Promise((resolve, reject) => {
        const lockMsg = self._checkLoginRateLimit();
        if (lockMsg) {
          reject(new Error(lockMsg));
          return;
        }
        if (!/^[a-z0-9_.-]+$/.test(username)) {
          self._recordLoginFailure();
          reject(new Error('Invalid username format.'));
          return;
        }

        self.db.ref('users/' + username).once('value', async snapshot => {
          try {
            if (snapshot.exists()) {
              const userData = snapshot.val();
              const isValid = await self.verifyPassword(password, userData.password);
              if (isValid) {
                if (userData.isActive === false) {
                  reject(new Error('This account has been deactivated.'));
                  return;
                }

                // Auto-upgrade legacy plaintext password to salted SHA-256 on login
                if (userData.password && !String(userData.password).startsWith('sha256$') && window.crypto && window.crypto.subtle) {
                  const upgradedHash = await self.hashPassword(password);
                  self.db.ref('users/' + username + '/password').set(upgradedHash).catch(() => {});
                }

                self._clearLoginFailures();
                const role = userData.role || (username === 'admin' ? 'super_admin' : (username.includes('admin') ? 'admin' : 'teacher'));
                const profile = {
                  uid: username,
                  username: username,
                  email: userData.email || (username + '@djhss.edu'),
                  displayName: userData.displayName || (username.toUpperCase()),
                  designation: userData.designation || (role === 'super_admin' ? 'Super Admin' : (role === 'admin' ? 'Admin' : 'Faculty')),
                  role: role,
                  linkedTeacherId: userData.linkedTeacherId || (role === 'teacher' ? username : null),
                  isActive: true
                };

                self._setSession(profile);
                self.logAudit('USER_LOGIN', 'users', username, { method: 'username_auth', role: role });
                resolve(profile);
              } else {
                self._recordLoginFailure();
                reject(new Error('Incorrect password.'));
              }
            } else {
              // Bootstrap ONLY super_admin if users/admin does not exist yet in DB
              if (username === 'admin' && password === 'admin') {
                const hashed = await self.hashPassword('admin');
                const adminRec = {
                  uid: 'admin',
                  username: 'admin',
                  password: hashed,
                  displayName: 'SUPER ADMINISTRATOR',
                  designation: 'Super Admin',
                  email: 'admin@djhss.edu',
                  phone: '',
                  role: 'super_admin',
                  isActive: true,
                  createdAt: new Date().toISOString(),
                  updatedAt: new Date().toISOString()
                };
                self.db.ref('users/admin').set(adminRec).catch(() => {});
                self._clearLoginFailures();
                const adminProfile = {
                  uid: 'admin',
                  username: 'admin',
                  email: 'admin@djhss.edu',
                  displayName: 'SUPER ADMINISTRATOR',
                  designation: 'Super Admin',
                  role: 'super_admin',
                  isActive: true
                };
                self._setSession(adminProfile);
                resolve(adminProfile);
              } else {
                self._recordLoginFailure();
                reject(new Error('Account not found. Please check your username.'));
              }
            }
          } catch (err) {
            reject(err);
          }
        });
      });
    },

    logout: function () {
      if (this.currentUser) {
        this.logAudit('USER_LOGOUT', 'users', this.currentUser.uid, {});
      }
      this.currentUser = null;
      sessionStorage.removeItem('djhss_user');
      sessionStorage.removeItem('loggedIn');
      sessionStorage.removeItem('djhss_login_at');
      if (this.auth) {
        this.auth.signOut().catch(() => {});
      }
      window.location.href = 'index.html';
    },

    /**
     * Send password reset email via Firebase Auth or create admin notification
     */
    sendPasswordReset: function (identifier) {
      const self = this;
      return new Promise((resolve, reject) => {
        identifier = (identifier || '').trim().toLowerCase();
        if (!identifier) {
          reject(new Error('Please enter your email or username.'));
          return;
        }

        const email = identifier.includes('@') ? identifier : (identifier + '@djhss.edu');

        if (self.auth && self.auth.sendPasswordResetEmail) {
          self.auth.sendPasswordResetEmail(email)
            .then(() => {
              self.logAudit('PASSWORD_RESET_REQUESTED', 'users', identifier, { email: email });
              resolve({ success: true, method: 'email', email: email });
            })
            .catch(err => {
              // Fallback: Check if user exists in RTDB
              self.db.ref('users/' + identifier).once('value').then(snap => {
                if (snap.exists()) {
                  self.db.ref('supportRequests').push({
                    type: 'PASSWORD_RESET',
                    user: identifier,
                    email: email,
                    timestamp: new Date().toISOString(),
                    status: 'Pending'
                  });
                  resolve({ success: true, method: 'admin_ticket', email: email });
                } else {
                  reject(err);
                }
              }).catch(() => reject(err));
            });
        } else {
          self.db.ref('supportRequests').push({
            type: 'PASSWORD_RESET',
            user: identifier,
            email: email,
            timestamp: new Date().toISOString(),
            status: 'Pending'
          });
          resolve({ success: true, method: 'admin_ticket', email: email });
        }
      });
    },

    /**
     * Self-service Password Reset verified by Username + Mobile Number + Year of Birth (no email required)
     */
    resetPasswordWithVerification: function (username, phone, birthYear, newPassword, confirmPassword) {
      const self = this;
      const cleanUser = String(username || '').trim().toLowerCase();
      const targetPhone = self._normalizePhone(phone);
      const targetYob = String(birthYear || '').trim();
      const pwd = String(newPassword || '').trim();
      const confirmPwd = String(confirmPassword || '').trim();

      return new Promise((resolve, reject) => {
        const lockMsg = self._checkLoginRateLimit();
        if (lockMsg) {
          reject(new Error(lockMsg));
          return;
        }
        if (!cleanUser) {
          reject(new Error('Please enter your Username.'));
          return;
        }
        if (!targetPhone || targetPhone.length < 10) {
          reject(new Error('Please enter your registered 10-digit Mobile Number.'));
          return;
        }
        if (!/^\d{4}$/.test(targetYob)) {
          reject(new Error('Please enter a valid 4-digit Year of Birth (e.g. 1990).'));
          return;
        }
        if (!pwd || pwd.length < 4) {
          reject(new Error('New password must be at least 4 characters long.'));
          return;
        }
        if (pwd !== confirmPwd) {
          reject(new Error('New password and Confirm password do not match.'));
          return;
        }

        self.db.ref('users/' + cleanUser).once('value').then(async snap => {
          if (!snap.exists()) {
            self._recordLoginFailure();
            reject(new Error('Verification failed. Please check your Username, Mobile Number, and Year of Birth.'));
            return;
          }
          const u = snap.val() || {};
          if (u.isActive === false) {
            reject(new Error('This account has been deactivated. Contact the administrator.'));
            return;
          }
          const storedPhone = self._normalizePhone(u.phone);
          const storedYob = String(u.birthYear || '').trim();

          if (!storedPhone || !storedYob) {
            reject(new Error('Mobile Number or Year of Birth has not been set for this account yet. Please contact the Administrator.'));
            return;
          }
          if (storedPhone !== targetPhone || storedYob !== targetYob) {
            self._recordLoginFailure();
            reject(new Error('Verification failed. Mobile Number or Year of Birth does not match our records.'));
            return;
          }

          const hashed = await self.hashPassword(pwd);
          await self.db.ref('users/' + cleanUser).update({
            password: hashed,
            updatedAt: new Date().toISOString()
          });
          self._clearLoginFailures();
          self.logAudit('PASSWORD_RESET_SELF', 'users', cleanUser, { method: 'phone_yob_verified' });
          resolve({ success: true, username: cleanUser });
        }).catch(reject);
      });
    },

    getCurrentUser: function () {
      if (!this.currentUser) {
        const cached = sessionStorage.getItem('djhss_user');
        if (cached) {
          try {
            this.currentUser = JSON.parse(cached);
          } catch (e) {
            this.currentUser = null;
          }
        }
      }
      // Enforce session timeout (8h staff/admin, 2h parent)
      if (this.currentUser) {
        const loginAt = parseInt(sessionStorage.getItem('djhss_login_at') || '0', 10);
        const maxAge = this.currentUser.role === 'parent' ? (2 * 3600 * 1000) : (8 * 3600 * 1000);
        if (loginAt && (Date.now() - loginAt) > maxAge) {
          this.currentUser = null;
          sessionStorage.removeItem('djhss_user');
          sessionStorage.removeItem('loggedIn');
          sessionStorage.removeItem('djhss_login_at');
          return null;
        }
      }
      return this.currentUser;
    },

    isAdmin: function () {
      const u = this.getCurrentUser();
      return u && (u.role === 'admin' || u.role === 'super_admin');
    },

    isSuperAdmin: function () {
      const u = this.getCurrentUser();
      return u && u.role === 'super_admin';
    },

    // =========================================================================
    // 2. ACADEMIC YEAR MANAGEMENT
    // =========================================================================

    getAcademicYears: function () {
      const self = this;
      return new Promise((resolve, reject) => {
        self.db.ref('academic_years').once('value')
          .then(snapshot => {
            const data = snapshot.val() || {};
            const list = Object.keys(data).map(key => ({
              id: key,
              ...data[key]
            }));

            // Sort years in descending chronological order
            list.sort((a, b) => (b.year || '').localeCompare(a.year || ''));
            resolve(list);
          })
          .catch(reject);
      });
    },

    getActiveAcademicYear: function () {
      const self = this;
      return new Promise((resolve, reject) => {
        self.getAcademicYears().then(years => {
          let active = years.find(y => y.status === 'Active' || y.isCurrent === true);
          if (!active && years.length > 0) active = years[0];
          if (!active) {
            // Default 2025-2026
            active = { id: 'AY_2025_2026', year: '2025-2026', status: 'Active', isCurrent: true };
          }
          self.activeAcademicYear = active;
          resolve(active);
        }).catch(reject);
      });
    },

    createAcademicYear: function (yearName, startDate, endDate, status) {
      const self = this;
      const yearId = 'AY_' + yearName.replace(/[^a-zA-Z0-9]/g, '_');
      const yearObj = {
        id: yearId,
        year: yearName,
        startDate: startDate || '',
        endDate: endDate || '',
        status: status || 'Draft',
        createdAt: new Date().toISOString(),
        createdBy: (self.currentUser && self.currentUser.uid) || 'admin'
      };

      return self.db.ref('academic_years/' + yearId).set(yearObj).then(() => {
        self.logAudit('CREATE_ACADEMIC_YEAR', 'academic_years', yearId, { year: yearName, status: status });
        if (status === 'Active') {
          return self.setActiveYear(yearId);
        }
        return yearObj;
      });
    },

    setActiveYear: function (yearId) {
      const self = this;
      return self.db.ref('academic_years').once('value').then(snapshot => {
        const data = snapshot.val() || {};
        const updates = {};
        Object.keys(data).forEach(id => {
          if (id === yearId) {
            updates[`academic_years/${id}/status`] = 'Active';
            updates[`academic_years/${id}/isCurrent`] = true;
          } else if (data[id].status === 'Active') {
            updates[`academic_years/${id}/status`] = 'Closed';
            updates[`academic_years/${id}/isCurrent`] = false;
          }
        });

        // Sync active session enrolments to settings/students and root paths
        return self.db.ref(`enrolments/${yearId}`).once('value').then(enrolSnap => {
          const yearEnrols = enrolSnap.val() || {};

          for (let c = 6; c <= 12; c++) {
            const classObj = yearEnrols[c];
            if (classObj && typeof classObj === 'object') {
              Object.keys(classObj).forEach(sec => {
                const sList = classObj[sec];
                if (Array.isArray(sList) && sList.length > 0) {
                  updates[`settings/students/${c}/${sec}`] = sList.map(s => s.name);
                } else {
                  updates[`settings/students/${c}/${sec}`] = null;
                }
              });
            } else {
              // Grade has no enrolments in this session (e.g. 6th and 11th after promotion)
              updates[`settings/students/${c}`] = null;
              updates[`students/${c}`] = null;
            }
          }

          return self.db.ref().update(updates).then(() => {
            self.logAudit('SET_ACTIVE_YEAR', 'academic_years', yearId, {});
          });
        });
      });
    },

    updateAcademicYearStatus: function (yearId, newStatus) {
      const self = this;
      return self.db.ref(`academic_years/${yearId}/status`).set(newStatus).then(() => {
        self.logAudit('UPDATE_YEAR_STATUS', 'academic_years', yearId, { newStatus: newStatus });
      });
    },

    // =========================================================================
    // 3. SCHOOL STRUCTURE: CLASSES, SECTIONS & REUSABLE SUBJECTS MASTER
    // =========================================================================

    getSubjectsMaster: function () {
      const self = this;
      return new Promise((resolve, reject) => {
        self.db.ref('subjects_master').once('value')
          .then(snapshot => {
            let data = snapshot.val();
            if (!data) {
              data = {};
              DEFAULT_SUBJECTS.forEach(s => {
                data[s.code] = s;
              });
              self.db.ref('subjects_master').set(data);
            }
            resolve(Object.values(data));
          })
          .catch(reject);
      });
    },

    saveSubjectMaster: function (subject) {
      const self = this;
      const code = subject.code.toUpperCase().replace(/\s+/g, '_');
      subject.code = code;
      subject.maxMarks = parseInt(subject.maxMarks, 10) || 100;
      subject.passMarks = parseInt(subject.passMarks, 10) || 35;

      return self.db.ref('subjects_master/' + code).set(subject).then(() => {
        self.logAudit('SAVE_SUBJECT_MASTER', 'subjects_master', code, subject);
        return subject;
      });
    },

    deleteSubjectMaster: function (code) {
      const self = this;
      const cleanCode = String(code || '').toUpperCase().replace(/\s+/g, '_');
      if (!cleanCode) return Promise.reject(new Error('Invalid subject code.'));
      return self.db.ref('subjects_master/' + cleanCode).remove().then(() => {
        self.logAudit('DELETE_SUBJECT_MASTER', 'subjects_master', cleanCode, {});
        return true;
      });
    },

    getStandardSubjects: function (classNum, section) {
      classNum = parseInt(classNum, 10);
      if (classNum <= 10) {
        return ["TAMIL", "ENGLISH", "MATHS", "SCIENCE", "SOCIAL SCIENCE"];
      } else {
        if (section === 'A') return ["TAMIL", "ENGLISH", "MATHS", "PHYSICS", "CHEMISTRY", "BIOLOGY"];
        if (section === 'A1') return ["TAMIL", "ENGLISH", "MATHS", "PHYSICS", "CHEMISTRY", "COMPUTER_SCIENCE"];
        if (section === 'B') return ["TAMIL", "ENGLISH", "MATHS", "PHYSICS", "CHEMISTRY", "COMPUTER_SCIENCE"];
        if (section === 'C') return ["TAMIL", "ENGLISH", "MATHS", "PHYSICS", "CHEMISTRY", "BIOLOGY"];
        if (section === 'D') return ["TAMIL", "ENGLISH", "HISTORY", "ECONOMICS", "COMMERCE", "ACCOUNTS"];
        if (section === 'E') return ["TAMIL", "ENGLISH", "ECONOMICS", "COMMERCE", "ACCOUNTS", "COMPUTER_APPLICATION"];
        if (section === 'F') return ["TAMIL", "ENGLISH", "BIOLOGY", "AGRI", "AGRI_PRACTICAL", "EMPS"];
        return ["TAMIL", "ENGLISH", "MATHS", "PHYSICS", "CHEMISTRY", "BIOLOGY"];
      }
    },

    // =========================================================================
    // 4. TEACHER MASTER & YEARLY WORKLOAD ASSIGNMENTS
    // =========================================================================

    getTeachersMaster: function () {
      const self = this;
      return new Promise((resolve, reject) => {
        self.db.ref('teachers_master').once('value')
          .then(snapshot => {
            const data = snapshot.val() || {};
            const list = Object.keys(data).map(id => ({
              id: id,
              ...data[id]
            }));
            resolve(list);
          })
          .catch(reject);
      });
    },

    saveTeacherMaster: function (teacher) {
      const self = this;
      const teacherId = teacher.id || ('TCH_' + Date.now());
      teacher.id = teacherId;
      teacher.isActive = teacher.isActive !== false;
      teacher.updatedAt = new Date().toISOString();

      return self.db.ref('teachers_master/' + teacherId).set(teacher).then(() => {
        self.logAudit('SAVE_TEACHER_MASTER', 'teachers_master', teacherId, { name: teacher.name });
        return teacher;
      });
    },

    // =========================================================================
    // 4B. TEACHER USER CREDENTIALS & LOGIN ACCOUNTS (CRUD)
    // =========================================================================

    /**
     * Fetch all teacher login accounts from users/
     */
    getTeacherUsers: function () {
      const self = this;
      return new Promise((resolve, reject) => {
        self.db.ref('users').once('value')
          .then(snapshot => {
            const data = snapshot.val() || {};
            const list = [];
            Object.keys(data).forEach(uKey => {
              const u = data[uKey];
              // Exclude main admin from teacher roster
              if (u.role === 'teacher' || (uKey !== 'admin' && u.role !== 'admin' && u.role !== 'super_admin')) {
                list.push({
                  username: u.username || uKey,
                  password: u.password || '',
                  displayName: u.displayName || uKey.toUpperCase(),
                  email: u.email || '',
                  phone: u.phone || '',
                  birthYear: u.birthYear || '',
                  role: 'teacher',
                  linkedTeacherId: u.linkedTeacherId || ('TCH_' + uKey.toUpperCase()),
                  isActive: u.isActive !== false,
                  createdAt: u.createdAt || '',
                  updatedAt: u.updatedAt || ''
                });
              }
            });

            // Sort by displayName ascending
            list.sort((a, b) => (a.displayName || '').localeCompare(b.displayName || ''));
            resolve(list);
          })
          .catch(reject);
      });
    },

    /**
     * Create or Update a Teacher User Login Account
     */
    saveTeacherUser: function (teacherData) {
      const self = this;
      return new Promise((resolve, reject) => {
        const rawUsername = (teacherData.username || '').trim().toLowerCase();
        const cleanUsername = rawUsername.replace(/[^a-z0-9_]/g, '');
        const password = (teacherData.password || '').trim();
        const displayName = (teacherData.displayName || teacherData.name || '').trim().toUpperCase();

        if (!cleanUsername) {
          reject(new Error('A valid alphanumeric username is required (e.g., gomathi, teacher_maths).'));
          return;
        }
        if (cleanUsername === 'admin') {
          reject(new Error('The username "admin" is reserved for the Super Admin account. Manage it in the Admin Accounts tab.'));
          return;
        }
        if (!displayName) {
          reject(new Error('Teacher Full Name is required.'));
          return;
        }

        const linkedId = teacherData.linkedTeacherId || ('TCH_' + cleanUsername.toUpperCase());
        const email = teacherData.email ? teacherData.email.trim().toLowerCase() : '';
        const phone = teacherData.phone ? teacherData.phone.trim() : '';
        const birthYear = teacherData.birthYear ? String(teacherData.birthYear).trim() : '';
        const isActive = teacherData.isActive !== false;

        if (birthYear && !/^\d{4}$/.test(birthYear)) {
          reject(new Error('Year of Birth must be a 4-digit year (e.g. 1988).'));
          return;
        }

        self.db.ref(`users/${cleanUsername}`).once('value').then(async existingSnap => {
          const existing = existingSnap.val();
          if (existing && (existing.role === 'admin' || existing.role === 'super_admin')) {
            reject(new Error(`Username "${cleanUsername}" belongs to an Administrator account. Choose a different username.`));
            return;
          }
          let finalPassword = existing && existing.password ? existing.password : '';
          if (password) {
            finalPassword = await self.hashPassword(password);
          } else if (!finalPassword) {
            reject(new Error('Password is required for a new teacher account.'));
            return;
          }

          const userObj = {
            uid: cleanUsername,
            username: cleanUsername,
            password: finalPassword,
            displayName: displayName,
            email: email,
            phone: phone,
            birthYear: birthYear || (existing && existing.birthYear ? existing.birthYear : ''),
            role: 'teacher',
            linkedTeacherId: linkedId,
            isActive: isActive,
            updatedAt: new Date().toISOString()
          };

          const teacherMasterObj = {
            id: linkedId,
            name: displayName,
            username: cleanUsername,
            email: email,
            phone: phone,
            birthYear: userObj.birthYear,
            isActive: isActive,
            updatedAt: new Date().toISOString()
          };

          const updates = {
            [`users/${cleanUsername}`]: userObj,
            [`teachers_master/${linkedId}`]: teacherMasterObj
          };

          self.db.ref().update(updates).then(() => {
            self.logAudit('SAVE_TEACHER_USER', 'users', cleanUsername, {
              displayName: displayName,
              isActive: isActive
            });
            resolve(userObj);
          }).catch(reject);
        }).catch(reject);
      });
    },

    /**
     * Toggle Active / Inactive status of a teacher login account
     */
    toggleTeacherUserStatus: function (username, newStatus) {
      const self = this;
      return new Promise((resolve, reject) => {
        self.db.ref(`users/${username}`).once('value').then(snap => {
          if (!snap.exists()) {
            reject(new Error('User account not found.'));
            return;
          }
          const u = snap.val();
          const linkedId = u.linkedTeacherId || ('TCH_' + username.toUpperCase());
          const updates = {
            [`users/${username}/isActive`]: newStatus,
            [`teachers_master/${linkedId}/isActive`]: newStatus
          };
          self.db.ref().update(updates).then(() => {
            self.logAudit('TOGGLE_TEACHER_STATUS', 'users', username, { isActive: newStatus });
            resolve(newStatus);
          }).catch(reject);
        }).catch(reject);
      });
    },

    /**
     * Delete a Teacher User Login Account
     */
    deleteTeacherUser: function (username, linkedTeacherId) {
      const self = this;
      return new Promise((resolve, reject) => {
        const linkedId = linkedTeacherId || ('TCH_' + (username || '').toUpperCase());
        const updates = {
          [`users/${username}`]: null,
          [`teachers_master/${linkedId}`]: null
        };

        self.db.ref().update(updates).then(() => {
          self.logAudit('DELETE_TEACHER_USER', 'users', username, {});
          resolve(true);
        }).catch(reject);
      });
    },

    // =========================================================================
    // 4C. SUPER ADMIN & DELEGATED ADMIN ACCOUNT MANAGEMENT (CRUD)
    // =========================================================================

    /**
     * Fetch all Admin and Super Admin accounts from users/
     */
    getAdminUsers: function () {
      const self = this;
      return new Promise((resolve, reject) => {
        self.db.ref('users').once('value')
          .then(snapshot => {
            const data = snapshot.val() || {};
            const list = [];
            Object.keys(data).forEach(uKey => {
              const u = data[uKey] || {};
              if (u.role === 'super_admin' || u.role === 'admin' || uKey === 'admin') {
                const role = u.role || (uKey === 'admin' ? 'super_admin' : 'admin');
                list.push({
                  username: u.username || uKey,
                  password: u.password || '',
                  displayName: u.displayName || uKey.toUpperCase(),
                  designation: u.designation || (role === 'super_admin' ? 'Super Admin' : 'Admin'),
                  email: u.email || '',
                  phone: u.phone || '',
                  birthYear: u.birthYear || '',
                  role: role,
                  isActive: u.isActive !== false,
                  createdBy: u.createdBy || '',
                  createdAt: u.createdAt || '',
                  updatedAt: u.updatedAt || ''
                });
              }
            });
            // Sort Super Admin first, then alphabetically by displayName
            list.sort((a, b) => {
              if (a.role === 'super_admin' && b.role !== 'super_admin') return -1;
              if (b.role === 'super_admin' && a.role !== 'super_admin') return 1;
              return (a.displayName || '').localeCompare(b.displayName || '');
            });
            resolve(list);
          })
          .catch(reject);
      });
    },

    /**
     * Create or Update an Admin account (Super Admin only)
     */
    saveAdminUser: function (adminData) {
      const self = this;
      return new Promise((resolve, reject) => {
        if (!self.isSuperAdmin()) {
          reject(new Error('Only the Super Admin can create or modify administrator accounts.'));
          return;
        }
        const rawUsername = (adminData.username || '').trim().toLowerCase();
        const cleanUsername = rawUsername.replace(/[^a-z0-9_]/g, '');
        const password = (adminData.password || '').trim();
        const displayName = (adminData.displayName || '').trim().toUpperCase();
        const designation = (adminData.designation || 'Admin').trim();

        if (!cleanUsername) {
          reject(new Error('A valid alphanumeric username is required (e.g. principal, correspondent).'));
          return;
        }
        if (!displayName) {
          reject(new Error('Full Name is required.'));
          return;
        }

        const isPrimarySuper = cleanUsername === 'admin';
        const role = isPrimarySuper ? 'super_admin' : 'admin';
        const isActive = isPrimarySuper ? true : (adminData.isActive !== false);

        self.db.ref(`users/${cleanUsername}`).once('value').then(async snap => {
          const existing = snap.val();
          if (existing && existing.role === 'teacher') {
            reject(new Error(`Username "${cleanUsername}" is already used by a teacher account. Please choose a different username.`));
            return;
          }
          let finalPassword = existing && existing.password ? existing.password : '';
          if (password) {
            finalPassword = await self.hashPassword(password);
          } else if (!finalPassword) {
            reject(new Error('Password is required for a new admin account.'));
            return;
          }
          const birthYear = adminData.birthYear ? String(adminData.birthYear).trim() : '';
          if (birthYear && !/^\d{4}$/.test(birthYear)) {
            reject(new Error('Year of Birth must be a 4-digit year (e.g. 1985).'));
            return;
          }
          const now = new Date().toISOString();
          const actor = (self.currentUser && self.currentUser.username) || 'admin';
          const userObj = {
            uid: cleanUsername,
            username: cleanUsername,
            password: finalPassword,
            displayName: displayName,
            designation: isPrimarySuper ? 'Super Admin' : designation,
            email: adminData.email ? adminData.email.trim().toLowerCase() : (existing && existing.email ? existing.email : ''),
            phone: adminData.phone ? adminData.phone.trim() : '',
            birthYear: birthYear || (existing && existing.birthYear ? existing.birthYear : ''),
            role: role,
            isActive: isActive,
            createdBy: (existing && existing.createdBy) || actor,
            createdAt: (existing && existing.createdAt) || now,
            updatedAt: now
          };

          self.db.ref(`users/${cleanUsername}`).set(userObj).then(() => {
            self.logAudit('SAVE_ADMIN_USER', 'users', cleanUsername, {
              displayName: displayName,
              designation: userObj.designation,
              role: role,
              isActive: isActive
            });
            resolve(userObj);
          }).catch(reject);
        }).catch(reject);
      });
    },

    /**
     * Toggle Active / Inactive status of a delegated admin account (Super Admin only)
     */
    toggleAdminUserStatus: function (username, newStatus) {
      const self = this;
      return new Promise((resolve, reject) => {
        if (!self.isSuperAdmin()) {
          reject(new Error('Only the Super Admin can change administrator account status.'));
          return;
        }
        username = (username || '').trim().toLowerCase();
        if (username === 'admin') {
          reject(new Error('The primary Super Admin account ("admin") cannot be deactivated.'));
          return;
        }
        self.db.ref(`users/${username}`).once('value').then(snap => {
          if (!snap.exists()) {
            reject(new Error('Admin account not found.'));
            return;
          }
          self.db.ref(`users/${username}`).update({
            isActive: newStatus,
            updatedAt: new Date().toISOString()
          }).then(() => {
            self.logAudit('TOGGLE_ADMIN_STATUS', 'users', username, { isActive: newStatus });
            resolve(newStatus);
          }).catch(reject);
        }).catch(reject);
      });
    },

    /**
     * Delete a delegated admin account (Super Admin only)
     */
    deleteAdminUser: function (username) {
      const self = this;
      return new Promise((resolve, reject) => {
        if (!self.isSuperAdmin()) {
          reject(new Error('Only the Super Admin can delete administrator accounts.'));
          return;
        }
        username = (username || '').trim().toLowerCase();
        if (username === 'admin') {
          reject(new Error('The primary Super Admin account ("admin") cannot be deleted.'));
          return;
        }
        self.db.ref(`users/${username}`).remove().then(() => {
          self.logAudit('DELETE_ADMIN_USER', 'users', username, {});
          resolve(true);
        }).catch(reject);
      });
    },

    /**
     * Get Teacher assignments for a given academic year
     */
    getTeacherAssignments: function (academicYearId) {
      const self = this;
      return new Promise((resolve, reject) => {
        self.db.ref(`teacher_assignments/${academicYearId}`).once('value')
          .then(snapshot => {
            resolve(snapshot.val() || {});
          })
          .catch(reject);
      });
    },

    /**
     * Assign a subject teacher or class teacher to Class + Section
     */
    saveTeacherAssignment: function (academicYearId, classNum, section, subject, teacherName, isClassTeacher) {
      const self = this;
      const path = `teacher_assignments/${academicYearId}/${classNum}/${section}`;
      const updates = {};

      if (isClassTeacher) {
        updates[`${path}/CLASS_TEACHER`] = teacherName;
      }
      if (subject) {
        updates[`${path}/${subject}`] = teacherName;
      }

      // Mirror to settings/teacherNames for backward compatibility
      if (subject) {
        updates[`settings/teacherNames/${classNum}/${section}/${subject}`] = teacherName;
      }
      if (isClassTeacher) {
        updates[`settings/teacherNames/${classNum}/${section}/CLASS_TEACHER`] = teacherName;
      }

      return self.db.ref().update(updates).then(() => {
        self.logAudit('SAVE_TEACHER_ASSIGNMENT', 'teacher_assignments', `${academicYearId}_${classNum}_${section}`, {
          subject: subject,
          teacher: teacherName,
          isClassTeacher: isClassTeacher
        });
      });
    },

    removeTeacherAssignment: function (academicYearId, classNum, section, subject) {
      const self = this;
      const path = `teacher_assignments/${academicYearId}/${classNum}/${section}/${subject}`;
      const mirror = `settings/teacherNames/${classNum}/${section}/${subject}`;

      const updates = {};
      updates[path] = null;
      updates[mirror] = null;

      return self.db.ref().update(updates).then(() => {
        self.logAudit('REMOVE_TEACHER_ASSIGNMENT', 'teacher_assignments', `${academicYearId}_${classNum}_${section}_${subject}`, {
          class: classNum,
          section: section,
          subject: subject
        });
        return true;
      });
    },

    /**
     * Get teaching workload and permissions for the logged-in teacher
     */
    getTeacherPermittedAssignments: function (academicYearId, teacherName) {
      const self = this;
      return new Promise((resolve, reject) => {
        self.getTeacherAssignments(academicYearId).then(allAssignments => {
          const permitted = {
            subjectAssignments: [], // { classNum, section, subject }
            classTeacherOf: []      // { classNum, section }
          };

          if (self.isAdmin()) {
            // Admins have access to everything
            for (let c = 6; c <= 12; c++) {
              ['A', 'A1', 'B', 'C', 'D', 'E', 'F'].forEach(sec => {
                const subjects = self.getStandardSubjects(c, sec);
                subjects.forEach(sub => {
                  permitted.subjectAssignments.push({ classNum: c, section: sec, subject: sub });
                });
                permitted.classTeacherOf.push({ classNum: c, section: sec });
              });
            }
            resolve(permitted);
            return;
          }

          const normalize = str => (str || '').trim().toUpperCase();
          const target = normalize(teacherName);

          // Deep merge with teacherNames if present
          const merged = {};
          if (typeof teacherNames !== 'undefined') {
            for (const c in teacherNames) {
              merged[c] = {};
              for (const s in teacherNames[c]) {
                merged[c][s] = { ...teacherNames[c][s] };
              }
            }
          }

          for (const c in allAssignments) {
            if (!merged[c]) merged[c] = {};
            for (const s in allAssignments[c]) {
              if (!merged[c][s]) merged[c][s] = {};
              Object.assign(merged[c][s], allAssignments[c][s]);
            }
          }

          Object.keys(merged).forEach(classNum => {
            const classObj = merged[classNum];
            Object.keys(classObj).forEach(section => {
              const secObj = classObj[section];

              // Check if class teacher
              if (secObj.CLASS_TEACHER && normalize(secObj.CLASS_TEACHER) === target) {
                permitted.classTeacherOf.push({ classNum: parseInt(classNum, 10), section: section });
              }

              // Check subject assignments
              Object.keys(secObj).forEach(key => {
                if (key !== 'CLASS_TEACHER' && normalize(secObj[key]) === target) {
                  permitted.subjectAssignments.push({
                    classNum: parseInt(classNum, 10),
                    section: section,
                    subject: key
                  });
                }
              });
            });
          });

          resolve(permitted);
        }).catch(reject);
      });
    },

    /**
     * Check if teacher is class teacher for specific class and section
     */
    isClassTeacherForSection: function (academicYearId, classNum, section, teacherName) {
      const self = this;
      if (self.isAdmin()) return Promise.resolve(true);
      return self.getTeacherPermittedAssignments(academicYearId, teacherName).then(perms => {
        return (perms.classTeacherOf || []).some(ct => ct.classNum === parseInt(classNum, 10) && ct.section === section);
      });
    },

    /**
     * Get specific subjects assigned to a teacher for a class and section
     */
    getTeacherAssignedSubjectsForClass: function (academicYearId, classNum, section, teacherName) {
      const self = this;
      if (self.isAdmin()) {
        return Promise.resolve(self.getStandardSubjects(classNum, section));
      }
      return self.getTeacherPermittedAssignments(academicYearId, teacherName).then(perms => {
        // If teacher is class teacher for this class, they have access to all subjects
        const isCT = (perms.classTeacherOf || []).some(ct => ct.classNum === parseInt(classNum, 10) && ct.section === section);
        if (isCT) {
          return self.getStandardSubjects(classNum, section);
        }
        // Otherwise return only assigned subjects
        const assigned = (perms.subjectAssignments || [])
          .filter(a => a.classNum === parseInt(classNum, 10) && a.section === section)
          .map(a => a.subject);
        return assigned;
      });
    },

    /**
     * Build per-faculty workload summary (total classes, total subjects, class teacher role)
     */
    getFacultyWorkloadSummary: function (academicYearId) {
      const self = this;
      return Promise.all([
        self.getTeacherAssignments(academicYearId),
        self.getTeachersMaster().catch(() => [])
      ]).then(([allAssignments, masterList]) => {
        const normalize = s => (s || '').trim().toUpperCase();
        const map = {};
        const ensureFaculty = (rawName) => {
          const name = normalize(rawName);
          if (!name) return null;
          if (!map[name]) {
            map[name] = {
              name: name,
              classSet: new Set(),
              subjectSet: new Set(),
              assignments: [],
              classTeacherOf: []
            };
          }
          return map[name];
        };

        // Include all active faculty from teachers_master (even if 0 assignments yet)
        (masterList || []).forEach(t => {
          if (t && t.name && t.isActive !== false) ensureFaculty(t.name);
        });

        const src = allAssignments || {};
        Object.keys(src).forEach(classNum => {
          const classObj = src[classNum] || {};
          Object.keys(classObj).forEach(section => {
            const secObj = classObj[section] || {};
            const clsSec = `${classNum}-${section}`;

            if (secObj.CLASS_TEACHER) {
              const ctFac = ensureFaculty(secObj.CLASS_TEACHER);
              if (ctFac && !ctFac.classTeacherOf.includes(clsSec)) {
                ctFac.classTeacherOf.push(clsSec);
                ctFac.classSet.add(clsSec);
              }
            }

            Object.keys(secObj).forEach(key => {
              if (key === 'CLASS_TEACHER') return;
              const fac = ensureFaculty(secObj[key]);
              if (!fac) return;
              fac.classSet.add(clsSec);
              fac.subjectSet.add(key);
              fac.assignments.push({
                classNum: parseInt(classNum, 10),
                section: section,
                classSection: clsSec,
                subject: key
              });
            });
          });
        });

        const sortClsSec = (a, b) => {
          const [ca, sa] = a.split('-');
          const [cb, sb] = b.split('-');
          return (Number(ca) - Number(cb)) || sa.localeCompare(sb);
        };

        return Object.values(map)
          .map(f => ({
            name: f.name,
            classes: Array.from(f.classSet).sort(sortClsSec),
            totalClasses: f.classSet.size,
            subjects: Array.from(f.subjectSet).sort(),
            totalSubjects: f.assignments.length,
            uniqueSubjectCount: f.subjectSet.size,
            classTeacherOf: f.classTeacherOf.sort(sortClsSec),
            assignments: f.assignments.sort((a, b) => (a.classNum - b.classNum) || a.section.localeCompare(b.section) || a.subject.localeCompare(b.subject))
          }))
          .sort((a, b) => (b.totalSubjects - a.totalSubjects) || a.name.localeCompare(b.name));
      });
    },

    // =========================================================================
    // 4D. PARENT PORTAL ACCESS (ROLL NO + CONTACT + APPROVAL GATE)
    // =========================================================================

    /**
     * Normalize phone number to last 10 digits for reliable matching
     */
    _normalizePhone: function (phone) {
      const digits = String(phone || '').replace(/\D/g, '');
      return digits.length > 10 ? digits.slice(-10) : digits;
    },

    /**
     * Update a student's Roll No, Parent Contact Number, and Parent View Approval flag
     */
    updateStudentParentAccess: function (academicYearId, classNum, section, studentIndex, accessData) {
      const self = this;
      return self.getEnrolments(academicYearId, classNum, section).then(list => {
        if (!list[studentIndex]) {
          throw new Error('Student record not found.');
        }
        const stu = list[studentIndex];
        const cleanRoll = String(accessData.rollNo !== undefined ? accessData.rollNo : (stu.rollNo || '')).trim().toUpperCase();
        const cleanPhone = String(accessData.parentPhone !== undefined ? accessData.parentPhone : (stu.parentPhone || '')).replace(/\D/g, '');
        const approved = accessData.parentViewApproved !== undefined ? Boolean(accessData.parentViewApproved) : Boolean(stu.parentViewApproved);

        if (cleanPhone && cleanPhone.length < 10) {
          throw new Error('Please enter a valid 10-digit parent contact number.');
        }

        stu.rollNo = cleanRoll;
        stu.parentPhone = cleanPhone;
        stu.parentViewApproved = approved;
        stu.parentUpdatedAt = new Date().toISOString();

        return self.db.ref(`enrolments/${academicYearId}/${classNum}/${section}`).set(list).then(() => {
          self.logAudit('UPDATE_PARENT_ACCESS', 'enrolments', stu.studentId || `${classNum}_${section}_${studentIndex}`, {
            name: stu.name,
            rollNo: cleanRoll,
            parentViewApproved: approved
          });
          return stu;
        });
      });
    },

    /**
     * Bulk approve or hide parent mark viewing for an entire class-section
     */
    bulkApproveParentView: function (academicYearId, classNum, section, approved) {
      const self = this;
      return self.getEnrolments(academicYearId, classNum, section).then(list => {
        if (!list || list.length === 0) return 0;
        const now = new Date().toISOString();
        let count = 0;
        list.forEach(stu => {
          if (stu && stu.status !== 'tc') {
            stu.parentViewApproved = Boolean(approved);
            stu.parentUpdatedAt = now;
            count++;
          }
        });
        return self.db.ref(`enrolments/${academicYearId}/${classNum}/${section}`).set(list).then(() => {
          self.logAudit('BULK_PARENT_ACCESS', 'enrolments', `${academicYearId}_${classNum}_${section}`, {
            approved: Boolean(approved),
            count: count
          });
          return count;
        });
      });
    },

    /**
     * Authenticate a Parent using Roll Number + Registered Contact Number
     * Strictly requires Admin or Class Teacher approval (parentViewApproved === true)
     */
    loginParent: function (rollNo, contactNumber) {
      const self = this;
      const targetRoll = String(rollNo || '').trim().toUpperCase();
      const targetPhone = self._normalizePhone(contactNumber);

      return new Promise((resolve, reject) => {
        if (!targetRoll) {
          reject(new Error('Please enter the student Roll Number.'));
          return;
        }
        if (!targetPhone || targetPhone.length < 10) {
          reject(new Error('Please enter a valid 10-digit registered contact number.'));
          return;
        }

        Promise.all([
          self.getAcademicYears(),
          self.db.ref('enrolments').once('value')
        ]).then(([years, enrolSnap]) => {
          const allEnrols = enrolSnap.val() || {};
          // Search active year first, then most recent years
          const orderedYears = (years || []).slice().sort((a, b) => {
            if (a.isCurrent && !b.isCurrent) return -1;
            if (!a.isCurrent && b.isCurrent) return 1;
            return (b.year || '').localeCompare(a.year || '');
          });

          let foundMatch = null;
          let foundUnapproved = false;

          for (const y of orderedYears) {
            const yearData = allEnrols[y.id] || {};
            const classes = Object.keys(yearData);
            for (const c of classes) {
              const secObj = yearData[c] || {};
              const sections = Object.keys(secObj);
              for (const sec of sections) {
                const list = Array.isArray(secObj[sec]) ? secObj[sec] : Object.values(secObj[sec] || {});
                for (let idx = 0; idx < list.length; idx++) {
                  const stu = list[idx];
                  if (!stu) continue;
                  const stuRoll = String(stu.rollNo || '').trim().toUpperCase();
                  const stuPhone = self._normalizePhone(stu.parentPhone);
                  if (stuRoll && stuPhone && stuRoll === targetRoll && stuPhone === targetPhone) {
                    if (stu.parentViewApproved === true) {
                      foundMatch = {
                        yearId: y.id,
                        yearLabel: y.year || y.id,
                        classNum: parseInt(c, 10),
                        section: sec,
                        studentIndex: idx,
                        studentName: stu.name,
                        studentId: stu.studentId || '',
                        rollNo: stuRoll,
                        parentPhone: stuPhone
                      };
                      break;
                    } else {
                      foundUnapproved = true;
                    }
                  }
                }
                if (foundMatch) break;
              }
              if (foundMatch) break;
            }
            if (foundMatch) break;
          }

          if (!foundMatch) {
            if (foundUnapproved) {
              reject(new Error('Parent viewing is not yet approved for this student. Please contact your Class Teacher or School Admin.'));
            } else {
              reject(new Error('No matching student found. Please check the Roll Number and Contact Number assigned by the teacher/admin.'));
            }
            return;
          }

          const parentProfile = {
            uid: 'parent_' + foundMatch.rollNo,
            username: 'parent_' + foundMatch.rollNo,
            displayName: foundMatch.studentName,
            designation: 'Parent',
            role: 'parent',
            isActive: true,
            student: foundMatch
          };

          self.currentUser = parentProfile;
          sessionStorage.setItem('djhss_user', JSON.stringify(parentProfile));
          sessionStorage.setItem('loggedIn', 'true');
          self.logAudit('PARENT_LOGIN', 'enrolments', foundMatch.studentId || foundMatch.rollNo, {
            yearId: foundMatch.yearId,
            class: foundMatch.classNum,
            section: foundMatch.section
          });
          resolve(parentProfile);
        }).catch(reject);
      });
    },

    /**
     * Fetch ALL exam marks strictly for a single approved student (for Parent Portal)
     */
    getStudentAllExamMarksForParent: function (studentInfo) {
      const self = this;
      if (!studentInfo) return Promise.resolve([]);
      const { yearId, classNum, section, studentName, studentIndex } = studentInfo;
      const subjects = self.getStandardSubjects(classNum, section);
      const normName = s => String(s || '').trim().toUpperCase();
      const targetName = normName(studentName);

      return self.db.ref(`marks_ledger/${yearId}/${classNum}/${section}`).once('value').then(snap => {
        const examsObj = snap.val() || {};
        const results = [];

        Object.keys(examsObj).forEach(examType => {
          const raw = examsObj[examType];
          const arr = Array.isArray(raw) ? raw : Object.values(raw || {});
          if (!arr.length) return;

          // Compute class ranks for passed students without leaking anyone's marks
          const scored = arr.map((st, idx) => {
            const mArr = (st && Array.isArray(st.marks)) ? st.marks : [];
            const aArr = (st && Array.isArray(st.absent)) ? st.absent : [];
            let total = 0, presentAny = false, allPass = true;
            subjects.forEach((_, i) => {
              const rm = mArr[i] !== undefined ? mArr[i] : 0;
              const isAb = Boolean(aArr[i]) || rm === 'absent' || rm === '00';
              if (isAb) {
                allPass = false;
              } else {
                presentAny = true;
                const n = typeof rm === 'number' ? rm : parseFloat(rm);
                const v = isNaN(n) ? 0 : n;
                total += v;
                if (v < 35) allPass = false;
              }
            });
            return {
              idx,
              name: normName(st && st.name),
              raw: st,
              total,
              status: !presentAny ? 'Absent' : (allPass ? 'Pass' : 'Fail')
            };
          });

          const passedSorted = scored.filter(x => x.status === 'Pass').sort((a, b) => b.total - a.total);
          const rankMap = {};
          passedSorted.forEach((x, rIdx) => { rankMap[x.idx] = rIdx + 1; });

          let match = scored.find(x => x.name && x.name === targetName);
          if (!match && typeof studentIndex === 'number' && scored[studentIndex] && !scored[studentIndex].name) {
            match = scored[studentIndex];
          }
          if (!match) return;

          const mArr = (match.raw && Array.isArray(match.raw.marks)) ? match.raw.marks : [];
          const aArr = (match.raw && Array.isArray(match.raw.absent)) ? match.raw.absent : [];
          const subjectRows = subjects.map((sub, i) => {
            const rm = mArr[i] !== undefined ? mArr[i] : 0;
            const isAb = Boolean(aArr[i]) || rm === 'absent' || rm === '00';
            const n = typeof rm === 'number' ? rm : parseFloat(rm);
            const val = isNaN(n) ? 0 : n;
            const grade = isAb ? 'AB' : (val >= 60 ? 'A' : (val >= 40 ? 'B' : (val >= 26 ? 'C' : 'D')));
            return {
              subject: sub,
              mark: isAb ? 'AB' : val,
              isAbsent: isAb,
              grade: grade,
              passed: !isAb && val >= 35
            };
          });

          const maxMarks = subjects.length * 100;
          results.push({
            examType: examType,
            subjects: subjectRows,
            total: match.total,
            maxMarks: maxMarks,
            percentage: maxMarks ? ((match.total / maxMarks) * 100).toFixed(2) : '0.00',
            status: match.status,
            rank: rankMap[match.idx] || null
          });
        });

        const examOrder = DEFAULT_EXAMS;
        results.sort((a, b) => {
          const ia = examOrder.indexOf(a.examType), ib = examOrder.indexOf(b.examType);
          return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib) || a.examType.localeCompare(b.examType);
        });
        return results;
      });
    },

    // =========================================================================
    // 5. STUDENT MASTER & YEARLY ENROLMENT LIFECYCLE
    // =========================================================================

    getStudentsMaster: function () {
      const self = this;
      return new Promise((resolve, reject) => {
        self.db.ref('students_master').once('value')
          .then(snapshot => {
            resolve(snapshot.val() || {});
          })
          .catch(reject);
      });
    },

    /**
     * Fetch enrolment list for a specific academic year, class, and section
     */
    getEnrolments: function (academicYearId, classNum, section) {
      const self = this;
      return new Promise((resolve, reject) => {
        const cNum = parseInt(classNum, 10);

        self.db.ref(`enrolments/${academicYearId}/${classNum}/${section}`).once('value')
          .then(snapshot => {
            const data = snapshot.val();
            if (data && Array.isArray(data)) {
              return resolve(data);
            } else if (data && typeof data === 'object') {
              return resolve(Object.values(data));
            }

            // Database-only mode: never fall back to local JS arrays.
            resolve([]);
          })
          .catch(reject);
      });
    },

    /**
     * Check if ANY exam marks have already been entered for this class & section in this academic year
     */
    checkIfMarksExistForClass: function (academicYearId, classNum, section) {
      const self = this;
      return new Promise((resolve) => {
        self.db.ref(`marks_ledger/${academicYearId}/${classNum}/${section}`).once('value', snap => {
          if (snap.exists()) {
            const val = snap.val();
            if (typeof val === 'object' && val !== null) {
              for (const examKey in val) {
                if (Array.isArray(val[examKey]) && val[examKey].length > 0) {
                  return resolve(true);
                }
              }
            }
          }

          // Check root students/ path
          self.db.ref(`students/${classNum}/${section}`).once('value', snap2 => {
            if (snap2.exists()) {
              const val2 = snap2.val();
              if (typeof val2 === 'object' && val2 !== null) {
                for (const examKey in val2) {
                  if (Array.isArray(val2[examKey]) && val2[examKey].length > 0) {
                    return resolve(true);
                  }
                }
              }
            }
            resolve(false);
          });
        });
      });
    },

    /**
     * Add student to class with alphabetical arrangement before 1st exam,
     * or append to end if marks are already entered.
     */
    addStudentToClass: function (academicYearId, classNum, section, studentName, options) {
      const self = this;
      options = options || {};
      studentName = (studentName || '').trim().toUpperCase();
      if (!studentName) return Promise.reject(new Error('Student name cannot be empty.'));
      classNum = parseInt(classNum, 10);

      const alumniRef = (classNum === 11 && options.from10thAlumni) ? options.from10thAlumni : null;

      return self.checkIfMarksExistForClass(academicYearId, classNum, section).then(marksExist => {
        return self.getEnrolments(academicYearId, classNum, section).then(async list => {
          // Check for duplicate name
          const exists = list.some(s => (s.name || '').trim().toUpperCase() === studentName);
          if (exists) {
            throw new Error(`Student "${studentName}" already exists in Standard ${classNum} - '${section}'.`);
          }

          let preservedId = (alumniRef && alumniRef.studentId) ? alumniRef.studentId : ('STU_' + Date.now() + '_' + Math.floor(Math.random() * 1000));
          let preservedPhone = (alumniRef && alumniRef.phone) ? String(alumniRef.phone).replace(/\D/g, '') : '';
          let removedAlumniMeta = null;
          const updates = {};

          // If returning 10th Alumni admitted into 11th Standard, remove from Alumni Directory first!
          if (alumniRef && alumniRef.yearKey) {
            const norm = s => String(s || '').trim().toUpperCase();
            const archSnap = await self.db.ref(`alumni_archive/${alumniRef.yearKey}`).once('value');
            const archRaw = archSnap.val();
            const archList = Array.isArray(archRaw) ? archRaw.slice() : Object.values(archRaw || {});
            const targetIdx = archList.findIndex((a, i) => {
              if (!a) return false;
              if (String(a.lastClass) !== '10') return false;
              if (alumniRef.studentId && a.studentId === alumniRef.studentId) return true;
              if (norm(a.name) === studentName && (!alumniRef.lastSection || String(a.lastSection) === String(alumniRef.lastSection))) {
                return true;
              }
              return (typeof alumniRef.archiveIndex === 'number' && i === alumniRef.archiveIndex && norm(a.name) === studentName);
            });

            if (targetIdx !== -1) {
              const removed = archList.splice(targetIdx, 1)[0];
              if (removed.studentId) preservedId = removed.studentId;
              if (!preservedPhone && (removed.phone || removed.parentPhone)) {
                preservedPhone = String(removed.phone || removed.parentPhone).replace(/\D/g, '');
              }
              removedAlumniMeta = {
                yearKey: alumniRef.yearKey,
                lastClass: 10,
                lastSection: removed.lastSection || alumniRef.lastSection || ''
              };
              updates[`alumni_archive/${alumniRef.yearKey}`] = archList;
              // Mirror settings/alumni if key exists
              const settingsSnap = await self.db.ref('settings/alumni').once('value').catch(() => ({ val: () => null }));
              const settingsAlum = settingsSnap.val() || {};
              const altKey = alumniRef.yearKey.replace(/^AY_/, '').replace(/_/g, '-');
              if (settingsAlum[alumniRef.yearKey]) {
                updates[`settings/alumni/${alumniRef.yearKey}`] = archList;
              } else if (settingsAlum[altKey]) {
                updates[`settings/alumni/${altKey}`] = archList;
              }
            }
          }

          const newStudentObj = {
            studentId: preservedId,
            name: studentName,
            status: 'active'
          };
          if (preservedPhone) newStudentObj.parentPhone = preservedPhone;
          if (removedAlumniMeta) newStudentObj.from10thAlumni = removedAlumniMeta;

          if (!marksExist) {
            // No marks recorded yet for this class! Sort alphabetically (A to Z)
            list.push(newStudentObj);
            list.sort((a, b) => (a.name || '').localeCompare(b.name || ''));
          } else {
            // Marks ALREADY exist! Append to end so indices never shift
            list.push(newStudentObj);
          }

          // Assign sequential 1-based roll numbers
          list.forEach((s, idx) => {
            s.rollNo = idx + 1;
          });

          // Save student to Master
          updates[`students_master/${newStudentObj.studentId}`] = {
            studentId: newStudentObj.studentId,
            name: newStudentObj.name,
            updatedAt: new Date().toISOString()
          };
          updates[`enrolments/${academicYearId}/${classNum}/${section}`] = list;
          updates[`settings/students/${classNum}/${section}`] = list.map(s => s.name);

          return self.db.ref().update(updates).then(() => {
            self.logAudit(removedAlumniMeta ? 'READMIT_10TH_ALUMNI' : 'ADD_STUDENT_TO_CLASS', 'enrolments', newStudentObj.studentId, {
              academicYear: academicYearId,
              class: classNum,
              section: section,
              name: studentName,
              removedFromAlumni: removedAlumniMeta || false,
              position: marksExist ? 'LAST_APPENDED' : 'ALPHABETICALLY_SORTED'
            });
            return {
              student: newStudentObj,
              list: list,
              marksExist: marksExist,
              appendedToEnd: marksExist,
              removedFromAlumni: Boolean(removedAlumniMeta)
            };
          });
        });
      });
    },

    saveStudentEnrolment: function (academicYearId, classNum, section, student) {
      const self = this;
      return self.getEnrolments(academicYearId, classNum, section).then(list => {
        const existingIdx = list.findIndex(s => s.name.toUpperCase() === student.name.toUpperCase());
        if (existingIdx >= 0) {
          list[existingIdx] = { ...list[existingIdx], ...student };
        } else {
          student.rollNo = list.length + 1;
          student.status = student.status || 'active';
          student.studentId = student.studentId || ('STU_' + Date.now() + '_' + Math.floor(Math.random() * 1000));
          list.push(student);
        }

        // Save student to Master records
        self.db.ref(`students_master/${student.studentId}`).set({
          studentId: student.studentId,
          name: student.name,
          updatedAt: new Date().toISOString()
        });

        // Mirror names array for backward compatibility
        const namesArray = list.map(s => s.name);
        self.db.ref(`settings/students/${classNum}/${section}`).set(namesArray);

        return self.db.ref(`enrolments/${academicYearId}/${classNum}/${section}`).set(list).then(() => {
          self.logAudit('SAVE_STUDENT_ENROLMENT', 'enrolments', student.studentId, {
            academicYear: academicYearId,
            class: classNum,
            section: section,
            name: student.name
          });
          return student;
        });
      });
    },

    updateStudentStatus: function (academicYearId, classNum, section, studentIndex, newStatus) {
      const self = this;
      return self.getEnrolments(academicYearId, classNum, section).then(async list => {
        const stu = list[studentIndex];
        if (!stu) return;
        stu.status = newStatus;
        if (newStatus === 'tc') {
          stu.tcDate = new Date().toISOString();
        }

        const updates = {
          [`enrolments/${academicYearId}/${classNum}/${section}`]: list
        };

        // When a student receives TC, also move them into Alumni Directory (deduplicated)
        if (newStatus === 'tc') {
          const yearSnap = await self.db.ref(`academic_years/${academicYearId}/year`).once('value').catch(() => ({ val: () => null }));
          const yearLabel = yearSnap.val() || academicYearId.replace(/^AY_/, '').replace(/_/g, '-');
          const archSnap = await self.db.ref(`alumni_archive/${academicYearId}`).once('value').catch(() => ({ val: () => [] }));
          const rawArch = archSnap.val();
          const archList = Array.isArray(rawArch) ? rawArch.slice() : Object.values(rawArch || {});
          const norm = s => String(s || '').trim().toUpperCase();
          const alreadyExists = archList.some(a =>
            a && ((stu.studentId && a.studentId === stu.studentId) ||
                  (norm(a.name) === norm(stu.name) && String(a.lastClass) === String(classNum) && String(a.lastSection) === String(section)))
          );
          if (!alreadyExists) {
            archList.push({
              studentId: stu.studentId || '',
              name: stu.name,
              lastClass: parseInt(classNum, 10),
              lastSection: String(section),
              yearLabel: yearLabel,
              phone: stu.parentPhone || '',
              status: 'TC',
              graduated: false,
              tcDate: stu.tcDate
            });
            updates[`alumni_archive/${academicYearId}`] = archList;
            const setSnap = await self.db.ref(`settings/alumni/${academicYearId}`).once('value').catch(() => ({ val: () => null }));
            if (setSnap.val() !== null) {
              updates[`settings/alumni/${academicYearId}`] = archList;
            }
          }
        }

        return self.db.ref().update(updates).then(() => {
          self.logAudit('UPDATE_STUDENT_STATUS', 'enrolments', stu.studentId || `${classNum}_${section}_${studentIndex}`, {
            status: newStatus,
            name: stu.name,
            movedToAlumni: newStatus === 'tc'
          });
          return stu;
        });
      });
    },

    updateStudentName: function (academicYearId, classNum, section, studentIndex, newName) {
      const self = this;
      const cleanName = String(newName || '').trim().toUpperCase();
      if (!cleanName) return Promise.reject(new Error('Student name cannot be empty.'));
      return self.getEnrolments(academicYearId, classNum, section).then(list => {
        if (!list[studentIndex]) throw new Error('Student record not found.');
        const oldName = list[studentIndex].name;
        const sid = list[studentIndex].studentId;
        list[studentIndex].name = cleanName;
        const updates = {
          [`enrolments/${academicYearId}/${classNum}/${section}`]: list,
          [`settings/students/${classNum}/${section}`]: list.map(s => s.name)
        };
        if (sid) updates[`students_master/${sid}/name`] = cleanName;
        return self.db.ref().update(updates).then(() => {
          self.logAudit('UPDATE_STUDENT_NAME', 'enrolments', sid || `${classNum}_${section}_${studentIndex}`, {
            oldName: oldName,
            newName: cleanName
          });
          return list[studentIndex];
        });
      });
    },

    deleteStudentFromClass: function (academicYearId, classNum, section, studentIndex) {
      const self = this;
      return self.getEnrolments(academicYearId, classNum, section).then(list => {
        if (!list[studentIndex]) throw new Error('Student record not found.');
        const removed = list.splice(studentIndex, 1)[0];
        const updates = {
          [`enrolments/${academicYearId}/${classNum}/${section}`]: list,
          [`settings/students/${classNum}/${section}`]: list.map(s => s.name)
        };
        return self.db.ref().update(updates).then(() => {
          self.logAudit('DELETE_STUDENT_ENROLMENT', 'enrolments', removed.studentId || `${classNum}_${section}_${studentIndex}`, {
            name: removed.name,
            academicYear: academicYearId,
            class: classNum,
            section: section
          });
          return removed;
        });
      });
    },

    // =========================================================================
    // 6. STUDENT PROMOTION & YEAR ROLLOVER CENTRE
    // =========================================================================

    /**
     * Preview cohort promotions from Source Year to Destination Year
     * Rules:
     * - Grades 6 to 9 promoted to 7, 8, 9, 10
     * - Grade 10: SSLC Board Cohort -> NOT promoted to 11th; Archived to 10th Alumni!
     * - Grade 11 promoted to Grade 12
     * - Grade 12: HSC Cohort -> Archived to 12th Alumni!
     * - Grade 11 destination year starts clean for new admissions by 11th Class Teachers / Admin.
     */
    previewPromotion: function (sourceYearId, destYearId) {
      const self = this;
      return new Promise((resolve, reject) => {
        self.db.ref(`enrolments/${sourceYearId}`).once('value')
          .then(snapshot => {
            const sourceData = snapshot.val() || {};
            const preview = {
              promotions: [],     // { studentId, name, currentClass, currentSection, nextClass, proposedSection, status }
              alumni: [],         // 10th and 12th graduating cohorts
              excluded: []        // TC, withdrawn, or inactive
            };

            for (let c = 6; c <= 12; c++) {
              const classObj = sourceData[c] || {};
              Object.keys(classObj).forEach(sec => {
                const studentList = classObj[sec] || [];
                studentList.forEach(student => {
                  const studentName = typeof student === 'string' ? student : student.name;
                  const studentStatus = (typeof student === 'object' && student.status) ? student.status : 'active';
                  const studentId = (typeof student === 'object' && student.studentId) ? student.studentId : ('STU_' + c + '_' + sec + '_' + studentName);

                  if (studentStatus === 'tc' || studentStatus === 'withdrawn') {
                    preview.excluded.push({
                      studentId: studentId,
                      name: studentName,
                      currentClass: c,
                      currentSection: sec,
                      reason: studentStatus.toUpperCase()
                    });
                  } else if (c === 10) {
                    // 10th Standard: Completes SSLC Board -> NOT promoted to 11th!
                    // Archived to 10th Alumni cohort. 11th standard has fresh admissions.
                    preview.alumni.push({
                      studentId: studentId,
                      name: studentName,
                      completedClass: 10,
                      section: sec,
                      level: '10th Standard (SSLC Completed)'
                    });
                  } else if (c === 12) {
                    // 12th Standard: Completes Higher Secondary -> Archived to 12th Alumni cohort
                    preview.alumni.push({
                      studentId: studentId,
                      name: studentName,
                      completedClass: 12,
                      section: sec,
                      level: '12th Standard (HSC Completed)'
                    });
                  } else if (c === 11) {
                    // 11th standard promoted to 12th!
                    preview.promotions.push({
                      studentId: studentId,
                      name: studentName,
                      currentClass: 11,
                      currentSection: sec,
                      nextClass: 12,
                      proposedSection: sec,
                      isRetained: false
                    });
                  } else {
                    // Grades 6, 7, 8, 9 promoted to 7, 8, 9, 10
                    preview.promotions.push({
                      studentId: studentId,
                      name: studentName,
                      currentClass: c,
                      currentSection: sec,
                      nextClass: c + 1,
                      proposedSection: sec,
                      isRetained: false
                    });
                  }
                });
              });
            }

            resolve(preview);
          })
          .catch(reject);
      });
    },

    /**
     * Execute promotion operation into destination year (Idempotent)
     */
    /**
     * Fetch 10th Standard Alumni matching a specific batch year and section (for 11th readmission)
     */
    get10thAlumniForSection: function (yearKey, section) {
      const self = this;
      return self.getAlumniArchive(yearKey).then(list => {
        return (list || [])
          .filter(a => String(a.lastClass) === '10' && (!section || String(a.lastSection).toUpperCase() === String(section).toUpperCase()))
          .sort((a, b) => (a.name || '').localeCompare(b.name || ''));
      });
    },

    /**
     * Execute promotion operation into destination year (Idempotent, exact alumni deduplication)
     */
    executePromotion: function (sourceYearId, destYearId, promotionsList, alumniList, sourceYearLabel) {
      const self = this;
      return Promise.all([
        self.db.ref(`enrolments/${sourceYearId}`).once('value').catch(() => ({ val: () => ({}) })),
        self.db.ref('alumni_archive').once('value').catch(() => ({ val: () => ({}) }))
      ]).then(([srcEnrolSnap, existingArchSnap]) => {
        const srcEnrols = srcEnrolSnap.val() || {};
        const existingArch = existingArchSnap.val() || {};
        const norm = s => String(s || '').trim().toUpperCase();

        // Lookup student metadata (parentPhone, from10thAlumni) from sourceYear enrolments
        const srcMetaById = {};
        const srcMetaByName = {};
        Object.keys(srcEnrols).forEach(c => {
          const cObj = srcEnrols[c] || {};
          Object.keys(cObj).forEach(sec => {
            const list = Array.isArray(cObj[sec]) ? cObj[sec] : Object.values(cObj[sec] || {});
            list.forEach(s => {
              if (!s) return;
              if (s.studentId) srcMetaById[s.studentId] = s;
              if (s.name) srcMetaByName[c + '|' + sec + '|' + norm(s.name)] = s;
            });
          });
        });

        const destEnrolments = {};
        for (let c = 6; c <= 12; c++) destEnrolments[c] = {};

        // Group promoted students into destination year structure (ALWAYS preserving mobile number & from10thAlumni!)
        promotionsList.forEach(item => {
          const targetClass = item.isRetained ? item.currentClass : item.nextClass;
          const targetSec = item.proposedSection || item.currentSection;
          if (!destEnrolments[targetClass][targetSec]) destEnrolments[targetClass][targetSec] = [];

          const prevMeta = (item.studentId && srcMetaById[item.studentId])
            || srcMetaByName[item.currentClass + '|' + item.currentSection + '|' + norm(item.name)]
            || {};
          const stuEntry = {
            studentId: item.studentId || prevMeta.studentId || ('STU_' + Date.now() + '_' + Math.floor(Math.random() * 1000)),
            name: item.name,
            status: 'active',
            promotedFrom: `${item.currentClass}-${item.currentSection}`
          };
          if (prevMeta.parentPhone || item.parentPhone) stuEntry.parentPhone = prevMeta.parentPhone || item.parentPhone;
          if (prevMeta.from10thAlumni) stuEntry.from10thAlumni = prevMeta.from10thAlumni;
          destEnrolments[targetClass][targetSec].push(stuEntry);
        });

        // Alphabetically sort and assign roll numbers
        for (let c = 6; c <= 12; c++) {
          Object.keys(destEnrolments[c]).forEach(sec => {
            destEnrolments[c][sec].sort((a, b) => (a.name || '').localeCompare(b.name || ''));
            destEnrolments[c][sec].forEach((s, idx) => { s.rollNo = idx + 1; });
          });
        }

        // Deduplicate & upgrade any earlier 10th alumni records for graduating 12th students (EXACT alumni count!)
        const alumniYearKey = (sourceYearLabel || sourceYearId || '2025-2026').replace(/[^a-zA-Z0-9]/g, '_');
        const alumniUpdates = {};
        const modifiedPriorYears = {};

        const finalAlumniList = (alumniList || []).map(a => {
          const meta = (a.studentId && srcMetaById[a.studentId]) || {};
          const enriched = { ...a };
          if (!enriched.phone && meta.parentPhone) enriched.phone = meta.parentPhone;
          if (String(enriched.lastClass) === '12') {
            const stuId = enriched.studentId || '';
            const from10 = meta.from10thAlumni || enriched.from10thAlumni || null;
            Object.keys(existingArch).forEach(yKey => {
              if (yKey === alumniYearKey) return;
              const arr = modifiedPriorYears[yKey] || (Array.isArray(existingArch[yKey]) ? existingArch[yKey].slice() : Object.values(existingArch[yKey] || {}));
              const filtered = arr.filter(old => {
                if (!old || String(old.lastClass) !== '10') return true;
                if (stuId && old.studentId && old.studentId === stuId) return false;
                if (from10 && yKey === from10.yearKey && norm(old.name) === norm(enriched.name) && String(old.lastSection) === String(from10.lastSection)) {
                  if (!enriched.phone && old.phone) enriched.phone = old.phone;
                  return false;
                }
                return true;
              });
              if (filtered.length !== arr.length) {
                modifiedPriorYears[yKey] = filtered;
              }
            });
          }
          return enriched;
        });

        // Apply cleaned prior-year alumni arrays
        Object.keys(modifiedPriorYears).forEach(yKey => {
          alumniUpdates[`alumni_archive/${yKey}`] = modifiedPriorYears[yKey];
        });

        // Deduplicate within the new year batch itself by (studentId || lastClass+lastSection+name)
        const seenBatch = new Set();
        const dedupedBatch = finalAlumniList.filter(a => {
          const key = a.studentId ? ('ID:' + a.studentId) : (String(a.lastClass) + '|' + String(a.lastSection) + '|' + norm(a.name));
          if (seenBatch.has(key)) return false;
          seenBatch.add(key);
          return true;
        });

        if (dedupedBatch.length > 0) {
          alumniUpdates[`settings/alumni/${sourceYearLabel || sourceYearId}`] = dedupedBatch;
          alumniUpdates[`alumni_archive/${alumniYearKey}`] = dedupedBatch;
        }

        const updates = {
          ...alumniUpdates,
          [`enrolments/${destYearId}`]: destEnrolments,
          // Auto-lock/close source academic year after full promotion
          [`academic_years/${sourceYearId}/status`]: 'Closed',
          [`academic_years/${sourceYearId}/isCurrent`]: false
        };

        for (let c = 6; c <= 12; c++) {
          Object.keys(destEnrolments[c]).forEach(sec => {
            updates[`settings/students/${c}/${sec}`] = destEnrolments[c][sec].map(s => s.name);
          });
        }

        return self.db.ref().update(updates).then(() => {
          self.logAudit('EXECUTE_PROMOTION', 'enrolments', `${sourceYearId}_to_${destYearId}`, {
            promotedCount: promotionsList.length,
            alumniCount: dedupedBatch.length,
            dedupedPriorYears: Object.keys(modifiedPriorYears).length,
            sourceYearLocked: true,
            sourceYear: sourceYearId,
            destinationYear: destYearId
          });
          return { success: true, count: promotionsList.length, alumniCount: dedupedBatch.length, sourceYearLocked: true };
        });
      });
    },

    /**
     * Retrieve Alumni Archive Records for Admin Portal Viewing
     */
    getAlumniArchive: function (yearKeyFilter) {
      const self = this;
      return Promise.all([
        self.db.ref('alumni_archive').once('value'),
        self.db.ref('enrolments').once('value').catch(() => ({ val: () => ({}) }))
      ]).then(([snapshot, enrolSnap]) => {
        const data = snapshot.val() || {};
        const enrolData = enrolSnap.val() || {};
        const norm = s => String(s || '').trim().toUpperCase();

        // Build lookup map of mobile numbers from enrolments by (yearId|name) and fallback (name)
        const phoneByYearName = {};
        const phoneByName = {};
        Object.keys(enrolData).forEach(yKey => {
          const yObj = enrolData[yKey] || {};
          Object.keys(yObj).forEach(c => {
            const cObj = yObj[c] || {};
            Object.keys(cObj).forEach(sec => {
              const list = Array.isArray(cObj[sec]) ? cObj[sec] : Object.values(cObj[sec] || {});
              list.forEach(st => {
                if (st && st.name && st.parentPhone) {
                  const n = norm(st.name);
                  phoneByYearName[yKey + '|' + n] = st.parentPhone;
                  if (!phoneByName[n]) phoneByName[n] = st.parentPhone;
                }
              });
            });
          });
        });

        let allAlumni = [];
        const pushItem = (yKey, item, idx) => {
          const n = norm(item && item.name);
          const phone = (item && (item.phone || item.parentPhone)) || phoneByYearName[yKey + '|' + n] || phoneByName[n] || '';
          allAlumni.push({ ...item, yearKey: yKey, archiveIndex: idx, phone: phone });
        };

        if (yearKeyFilter && Array.isArray(data[yearKeyFilter])) {
          data[yearKeyFilter].forEach((item, idx) => pushItem(yearKeyFilter, item, idx));
        } else {
          Object.keys(data).forEach(yKey => {
            if (Array.isArray(data[yKey])) {
              data[yKey].forEach((item, idx) => pushItem(yKey, item, idx));
            }
          });
        }
        return allAlumni;
      }).catch(() => []);
    },

    /**
     * Save/update Mobile Number on an alumni archive record
     */
    updateAlumniPhone: function (yearKey, archiveIndex, phone) {
      const self = this;
      const cleanPhone = String(phone || '').replace(/\D/g, '');
      if (cleanPhone && cleanPhone.length < 10) {
        return Promise.reject(new Error('Please enter a valid 10-digit mobile number.'));
      }
      return self.db.ref(`alumni_archive/${yearKey}/${archiveIndex}`).update({
        phone: cleanPhone,
        updatedAt: new Date().toISOString()
      }).then(() => {
        self.logAudit('UPDATE_ALUMNI_PHONE', 'alumni_archive', `${yearKey}_${archiveIndex}`, { hasPhone: Boolean(cleanPhone) });
        return cleanPhone;
      });
    },

    /**
     * Load FULL academic history (all sections studied + all exam marks across all years) for an alumni student
     */
    getAlumniFullProfile: function (alumniItem) {
      const self = this;
      const norm = s => String(s || '').trim().toUpperCase();
      const targetName = norm(alumniItem && alumniItem.name);
      const targetId = alumniItem && alumniItem.studentId ? String(alumniItem.studentId) : '';

      return Promise.all([
        self.getAcademicYears(),
        self.db.ref('enrolments').once('value'),
        self.db.ref('marks_ledger').once('value')
      ]).then(([years, enrolSnap, marksSnap]) => {
        const yearLabels = {};
        (years || []).forEach(y => { yearLabels[y.id] = y.year || y.id; });
        const allEnrols = enrolSnap.val() || {};
        const allMarks = marksSnap.val() || {};

        const studiedSections = [];
        const sectionKeySet = new Set();
        let phone = (alumniItem && alumniItem.phone) || '';

        Object.keys(allEnrols).sort().forEach(yKey => {
          const yObj = allEnrols[yKey] || {};
          Object.keys(yObj).forEach(cls => {
            const cObj = yObj[cls] || {};
            Object.keys(cObj).forEach(sec => {
              const list = Array.isArray(cObj[sec]) ? cObj[sec] : Object.values(cObj[sec] || {});
              const found = list.find(st => st && ((targetId && st.studentId === targetId) || norm(st.name) === targetName));
              if (found) {
                const k = `${yKey}|${cls}|${sec}`;
                sectionKeySet.add(k);
                if (!phone && found.parentPhone) phone = found.parentPhone;
                studiedSections.push({
                  yearId: yKey,
                  yearLabel: yearLabels[yKey] || yKey.replace('AY_', '').replace('_', '-'),
                  classNum: parseInt(cls, 10),
                  section: sec,
                  rollNo: found.rollNo || '',
                  status: found.status || 'active',
                  phone: found.parentPhone || ''
                });
              }
            });
          });
        });

        // Also include alumni's recorded graduation class-section in case enrolments missed it
        if (alumniItem && alumniItem.yearKey && alumniItem.lastClass && alumniItem.lastSection) {
          const gk = `${alumniItem.yearKey}|${alumniItem.lastClass}|${alumniItem.lastSection}`;
          if (!sectionKeySet.has(gk)) {
            sectionKeySet.add(gk);
            studiedSections.push({
              yearId: alumniItem.yearKey,
              yearLabel: alumniItem.yearLabel || yearLabels[alumniItem.yearKey] || alumniItem.yearKey,
              classNum: parseInt(alumniItem.lastClass, 10),
              section: alumniItem.lastSection,
              rollNo: '',
              status: 'graduated',
              phone: phone
            });
          }
        }

        const examHistory = [];
        const examOrder = DEFAULT_EXAMS;

        Object.keys(allMarks).sort().forEach(yKey => {
          const yObj = allMarks[yKey] || {};
          Object.keys(yObj).forEach(cls => {
            const cObj = yObj[cls] || {};
            Object.keys(cObj).forEach(sec => {
              const secExams = cObj[sec] || {};
              const subjects = self.getStandardSubjects(parseInt(cls, 10), sec);

              Object.keys(secExams).forEach(examType => {
                const raw = secExams[examType];
                const arr = Array.isArray(raw) ? raw : Object.values(raw || {});
                const matchIdx = arr.findIndex(st => st && norm(st.name) === targetName);
                if (matchIdx === -1) return;

                // Track section if discovered via marks_ledger
                const mk = `${yKey}|${cls}|${sec}`;
                if (!sectionKeySet.has(mk)) {
                  sectionKeySet.add(mk);
                  studiedSections.push({
                    yearId: yKey,
                    yearLabel: yearLabels[yKey] || yKey.replace('AY_', '').replace('_', '-'),
                    classNum: parseInt(cls, 10),
                    section: sec,
                    rollNo: '',
                    status: 'recorded',
                    phone: ''
                  });
                }

                // Compute ranks for class-section-exam
                const scored = arr.map((st, idx) => {
                  const mArr = (st && Array.isArray(st.marks)) ? st.marks : [];
                  const aArr = (st && Array.isArray(st.absent)) ? st.absent : [];
                  let total = 0, presentAny = false, allPass = true;
                  subjects.forEach((_, i) => {
                    const rm = mArr[i] !== undefined ? mArr[i] : 0;
                    const isAb = Boolean(aArr[i]) || rm === 'absent' || rm === '00';
                    if (isAb) allPass = false;
                    else {
                      presentAny = true;
                      const n = typeof rm === 'number' ? rm : parseFloat(rm);
                      const v = isNaN(n) ? 0 : n;
                      total += v;
                      if (v < 35) allPass = false;
                    }
                  });
                  return { idx, total, status: !presentAny ? 'Absent' : (allPass ? 'Pass' : 'Fail') };
                });
                const passedSorted = scored.filter(x => x.status === 'Pass').sort((a, b) => b.total - a.total);
                const rankIdx = passedSorted.findIndex(x => x.idx === matchIdx);
                const mine = scored[matchIdx];
                const rawMine = arr[matchIdx];
                const mArr = Array.isArray(rawMine.marks) ? rawMine.marks : [];
                const aArr = Array.isArray(rawMine.absent) ? rawMine.absent : [];
                const subjectRows = subjects.map((sub, i) => {
                  const rm = mArr[i] !== undefined ? mArr[i] : 0;
                  const isAb = Boolean(aArr[i]) || rm === 'absent' || rm === '00';
                  const n = typeof rm === 'number' ? rm : parseFloat(rm);
                  const val = isNaN(n) ? 0 : n;
                  const grade = isAb ? 'AB' : (val >= 60 ? 'A' : (val >= 40 ? 'B' : (val >= 26 ? 'C' : 'D')));
                  return { subject: sub, mark: isAb ? 'AB' : val, isAbsent: isAb, grade, passed: !isAb && val >= 35 };
                });

                const maxMarks = subjects.length * 100;
                examHistory.push({
                  yearId: yKey,
                  yearLabel: yearLabels[yKey] || yKey.replace('AY_', '').replace('_', '-'),
                  classNum: parseInt(cls, 10),
                  section: sec,
                  examType: examType,
                  subjects: subjectRows,
                  total: mine.total,
                  maxMarks: maxMarks,
                  percentage: maxMarks ? ((mine.total / maxMarks) * 100).toFixed(2) : '0.00',
                  status: mine.status,
                  rank: rankIdx !== -1 ? (rankIdx + 1) : null
                });
              });
            });
          });
        });

        studiedSections.sort((a, b) => b.yearId.localeCompare(a.yearId) || (b.classNum - a.classNum));
        examHistory.sort((a, b) => {
          if (a.yearId !== b.yearId) return b.yearId.localeCompare(a.yearId);
          const ia = examOrder.indexOf(a.examType), ib = examOrder.indexOf(b.examType);
          return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
        });

        return {
          name: alumniItem.name,
          phone: phone,
          graduationYear: alumniItem.yearLabel || yearLabels[alumniItem.yearKey] || alumniItem.yearKey,
          lastClass: alumniItem.lastClass,
          lastSection: alumniItem.lastSection,
          studiedSections: studiedSections,
          examHistory: examHistory
        };
      });
    },

    // =========================================================================
    // 7. EXAM DEFINITIONS & SECURE MARK LEDGER
    // =========================================================================

    getExamsList: function (academicYearId) {
      const self = this;
      return new Promise((resolve, reject) => {
        self.db.ref(`exams/${academicYearId}`).once('value')
          .then(snapshot => {
            let data = snapshot.val();
            if (!data) {
              data = {};
              DEFAULT_EXAMS.forEach(name => {
                const id = name.replace(/[^a-zA-Z0-9]/g, '_');
                data[id] = { id: id, name: name, maxMarks: 100, passMarks: 35, status: 'Active' };
              });
              self.db.ref(`exams/${academicYearId}`).set(data);
            }
            resolve(Object.values(data));
          })
          .catch(reject);
      });
    },

    /**
     * Compute Mark Entry Completion Status (Class-Section wise AND Faculty wise) for Admin / Super Admin
     */
    getMarkEntryStatus: function (academicYearId, examType) {
      const self = this;
      return Promise.all([
        self.getTeacherAssignments(academicYearId),
        self.db.ref(`enrolments/${academicYearId}`).once('value').then(s => s.val() || {}),
        self.db.ref(`marks_ledger/${academicYearId}`).once('value').then(s => s.val() || {})
      ]).then(([assignments, enrols, ledger]) => {
        const sectionKeys = new Set();
        const collectKeys = (obj) => {
          Object.keys(obj || {}).forEach(cls => {
            Object.keys(obj[cls] || {}).forEach(sec => {
              sectionKeys.add(`${cls}|${sec}`);
            });
          });
        };
        collectKeys(assignments);
        collectKeys(enrols);

        const isSubjectEntered = (marksArr, subIdx) => {
          if (!marksArr || marksArr.length === 0) return false;
          for (let i = 0; i < marksArr.length; i++) {
            const st = marksArr[i];
            if (!st) continue;
            const rawM = Array.isArray(st.marks) ? st.marks[subIdx] : undefined;
            const isAb = (Array.isArray(st.absent) && st.absent[subIdx] === true) || rawM === 'absent';
            if (isAb) return true;
            const n = typeof rawM === 'number' ? rawM : parseFloat(rawM);
            if (!isNaN(n) && n > 0) return true;
          }
          return false;
        };

        const sortedKeys = Array.from(sectionKeys).sort((a, b) => {
          const [ca, sa] = a.split('|');
          const [cb, sb] = b.split('|');
          return (Number(ca) - Number(cb)) || sa.localeCompare(sb);
        });

        const sections = [];
        const facultyMap = {};
        const ensureFac = (name) => {
          const key = String(name || '').trim().toUpperCase();
          if (!key) return null;
          if (!facultyMap[key]) {
            facultyMap[key] = { name: key, completedItems: [], pendingItems: [] };
          }
          return facultyMap[key];
        };

        sortedKeys.forEach(k => {
          const [cls, sec] = k.split('|');
          const clsSec = `${cls}-${sec}`;
          const subjects = self.getStandardSubjects(parseInt(cls, 10), sec);
          const secAssign = (assignments && assignments[cls] && assignments[cls][sec]) || {};
          const rawMarks = ledger && ledger[cls] && ledger[cls][sec] && ledger[cls][sec][examType];
          const marksArr = rawMarks ? (Array.isArray(rawMarks) ? rawMarks : Object.values(rawMarks)) : [];

          const enteredSubjects = [];
          const pendingSubjects = [];

          subjects.forEach((sub, sIdx) => {
            const teacher = secAssign[sub] ? String(secAssign[sub]).trim().toUpperCase() : '';
            const entered = isSubjectEntered(marksArr, sIdx);
            if (entered) {
              enteredSubjects.push({ subject: sub, teacher });
            } else {
              pendingSubjects.push({ subject: sub, teacher });
            }

            if (teacher) {
              const fac = ensureFac(teacher);
              if (fac) {
                if (entered) fac.completedItems.push({ classSection: clsSec, subject: sub });
                else fac.pendingItems.push({ classSection: clsSec, subject: sub });
              }
            }
          });

          let status = 'pending';
          if (enteredSubjects.length === subjects.length && subjects.length > 0) status = 'complete';
          else if (enteredSubjects.length > 0) status = 'partial';

          sections.push({
            classNum: parseInt(cls, 10),
            section: sec,
            classSection: clsSec,
            totalSubjects: subjects.length,
            enteredSubjects,
            pendingSubjects,
            status
          });
        });

        const faculties = Object.values(facultyMap)
          .map(f => ({
            name: f.name,
            completedItems: f.completedItems,
            pendingItems: f.pendingItems,
            total: f.completedItems.length + f.pendingItems.length,
            allCompleted: f.pendingItems.length === 0 && f.completedItems.length > 0
          }))
          .sort((a, b) => (b.pendingItems.length - a.pendingItems.length) || a.name.localeCompare(b.name));

        const summary = {
          totalSections: sections.length,
          completedSections: sections.filter(s => s.status === 'complete').length,
          partialSections: sections.filter(s => s.status === 'partial').length,
          pendingSections: sections.filter(s => s.status !== 'complete').length,
          totalFaculties: faculties.length,
          completedFaculties: faculties.filter(f => f.allCompleted).length,
          pendingFaculties: faculties.filter(f => !f.allCompleted).length
        };

        return { summary, sections, faculties };
      });
    },

    /**
     * Get marks scoped by Academic Year, Class, Section, and Exam Type
     */
    getExamMarks: function (academicYearId, classNum, section, examType) {
      const self = this;
      return new Promise((resolve, reject) => {
        // First check scoped path: marks_ledger/{academicYearId}/{classNum}/{section}/{examType}
        self.db.ref(`marks_ledger/${academicYearId}/${classNum}/${section}/${examType}`).once('value')
          .then(snapshot => {
            let data = snapshot.val();
            if (data && Array.isArray(data)) {
              resolve(data);
            } else {
              // Backward-compatibility lookup from root: students/{classNum}/{section}/{examType}
              // Active academic year (2025-2026) mirrors to students/
              if (!academicYearId || academicYearId === 'AY_2025_2026') {
                self.db.ref(`students/${classNum}/${section}/${examType}`).once('value')
                  .then(snap2 => {
                    resolve(snap2.val() || []);
                  }).catch(() => resolve([]));
              } else {
                resolve([]);
              }
            }
          })
          .catch(reject);
      });
    },

    /**
     * Save marks ledger with actor tracking and audit history.
     * Supports single-subject merge: If subjectIndex is provided (subject teacher only),
     * merges with existing student marks without overwriting other subjects!
     */
    saveExamMarks: function (academicYearId, classNum, section, examType, submittedStudentsData, targetSubjectIndex) {
      const self = this;
      const user = self.getCurrentUser();
      const actorUid = (user && user.uid) || 'unknown';

      // Function to perform database write
      const commitWrite = (finalData) => {
        const updates = {
          [`marks_ledger/${academicYearId}/${classNum}/${section}/${examType}`]: finalData
        };

        // Mirror to root students/ for active session
        if (!academicYearId || academicYearId === 'AY_2025_2026') {
          updates[`students/${classNum}/${section}/${examType}`] = finalData;
        }

        return self.db.ref().update(updates).then(() => {
          self.logAudit('SUBMIT_MARKS', 'marks_ledger', `${academicYearId}_${classNum}_${section}_${examType}`, {
            studentCount: finalData.length,
            actor: actorUid,
            subjectIndex: targetSubjectIndex !== undefined && targetSubjectIndex !== null ? targetSubjectIndex : 'ALL'
          });
          return { success: true };
        });
      };

      // If Class Teacher or Admin (editing all subjects), write directly
      if (targetSubjectIndex === undefined || targetSubjectIndex === null) {
        return commitWrite(submittedStudentsData);
      }

      // If Subject Teacher (editing single subject at targetSubjectIndex):
      // Merge submitted mark into existing marks array!
      return self.getExamMarks(academicYearId, classNum, section, examType).then(existingMarks => {
        const subjects = self.getStandardSubjects(classNum, section);
        const mergedList = [];

        // Build map of existing records by normalized name
        const existingMap = new Map();
        (existingMarks || []).forEach(em => {
          if (em && em.name) existingMap.set(em.name.trim().toUpperCase(), em);
        });

        submittedStudentsData.forEach(subItem => {
          const sName = (subItem.name || '').trim().toUpperCase();
          const existing = existingMap.get(sName);

          let marksArr = [];
          let absentArr = [];

          if (existing && Array.isArray(existing.marks)) {
            marksArr = [...existing.marks];
            absentArr = Array.isArray(existing.absent) ? [...existing.absent] : Array(subjects.length).fill(false);
          } else {
            marksArr = Array(subjects.length).fill(0);
            absentArr = Array(subjects.length).fill(false);
          }

          // Ensure array size matches total standard subjects
          while (marksArr.length < subjects.length) marksArr.push(0);
          while (absentArr.length < subjects.length) absentArr.push(false);

          // Update target subject index or indices without overwriting other subjects
          if (Array.isArray(targetSubjectIndex)) {
            targetSubjectIndex.forEach((tIdx, pos) => {
              const newMark = subItem.marks && subItem.marks[pos] !== undefined ? subItem.marks[pos] : 0;
              const newAbsent = subItem.absent && subItem.absent[pos] !== undefined ? subItem.absent[pos] : false;
              marksArr[tIdx] = newMark;
              absentArr[tIdx] = newAbsent;
            });
          } else {
            const newMark = subItem.marks && subItem.marks[0] !== undefined ? subItem.marks[0] : 0;
            const newAbsent = subItem.absent && subItem.absent[0] !== undefined ? subItem.absent[0] : false;
            marksArr[targetSubjectIndex] = newMark;
            absentArr[targetSubjectIndex] = newAbsent;
          }

          // Recompute total across all subjects
          let total = 0;
          marksArr.forEach((m, idx) => {
            if (!absentArr[idx] && m !== 'absent' && m !== '00') {
              const val = parseInt(m, 10);
              if (!isNaN(val)) total += val;
            }
          });

          mergedList.push({
            name: subItem.name,
            marks: marksArr,
            absent: absentArr,
            total: total
          });
        });

        return commitWrite(mergedList);
      });
    },

    /**
     * Ingest historical archive into scoped marks ledger
     */
    ingestHistoricalArchive: function (yearId, archiveData) {
      const self = this;
      return new Promise((resolve, reject) => {
        if (!archiveData || !archiveData.students) {
          reject(new Error("Invalid backup format: missing 'students' property."));
          return;
        }

        const updates = {};
        const stuRoot = archiveData.students;

        for (let c = 6; c <= 12; c++) {
          if (stuRoot[c]) {
            for (const sec in stuRoot[c]) {
              const examObj = stuRoot[c][sec];
              for (const exam in examObj) {
                updates[`marks_ledger/${yearId}/${c}/${sec}/${exam}`] = examObj[exam];
              }
            }
          }
        }

        self.db.ref().update(updates).then(() => {
          self.logAudit('INGEST_HISTORICAL_ARCHIVE', 'marks_ledger', yearId, {
            totalEntries: Object.keys(updates).length
          });
          resolve({ success: true, count: Object.keys(updates).length });
        }).catch(reject);
      });
    },

    // =========================================================================
    // 8. AUDIT LOGGING SERVICE
    // =========================================================================

    logAudit: function (action, targetType, targetId, details) {
      try {
        const user = this.getCurrentUser();
        const logEntry = {
          timestamp: new Date().toISOString(),
          actorUid: (user && user.uid) || 'guest',
          actorName: (user && user.displayName) || 'Guest User',
          actorRole: (user && user.role) || 'anonymous',
          action: action,
          targetType: targetType,
          targetId: String(targetId || ''),
          details: details || {}
        };
        this.db.ref('audit_logs').push(logEntry);
      } catch (err) {
        console.warn('Audit logging failed silently:', err);
      }
    },

    getAuditLogs: function (limit) {
      const self = this;
      limit = limit || 50;
      return new Promise((resolve, reject) => {
        self.db.ref('audit_logs').limitToLast(limit).once('value')
          .then(snapshot => {
            const data = snapshot.val() || {};
            const list = Object.keys(data).map(k => ({
              id: k,
              ...data[k]
            }));
            list.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
            resolve(list);
          })
          .catch(reject);
      });
    },

    // =========================================================================
    // 9. AUTOMATED INITIALIZATION & SEED MIGRATION
    // =========================================================================

    ensureInitialStructure: function () {
      const self = this;
      return new Promise(resolve => {
        self.db.ref('academic_years').once('value').then(snap => {
          if (!snap.exists()) {
            const initialYears = {
              'AY_2024_2025': {
                id: 'AY_2024_2025',
                year: '2024-2025',
                startDate: '2024-06-01',
                endDate: '2025-05-31',
                status: 'Closed',
                isCurrent: false
              },
              'AY_2025_2026': {
                id: 'AY_2025_2026',
                year: '2025-2026',
                startDate: '2025-06-01',
                endDate: '2026-05-31',
                status: 'Active',
                isCurrent: true
              },
              'AY_2026_2027': {
                id: 'AY_2026_2027',
                year: '2026-2027',
                startDate: '2026-06-01',
                endDate: '2027-05-31',
                status: 'Draft',
                isCurrent: false
              }
            };
            self.db.ref('academic_years').set(initialYears);
          }
        });

        // Ensure primary Super Admin account exists in RTDB (admin / admin)
        self.db.ref('users/admin').once('value').then(snap => {
          if (!snap.exists()) {
            self.db.ref('users/admin').set({
              uid: 'admin',
              username: 'admin',
              password: 'admin',
              displayName: 'SUPER ADMINISTRATOR',
              designation: 'Super Admin',
              email: 'admin@djhss.edu',
              phone: '',
              role: 'super_admin',
              isActive: true,
              createdAt: new Date().toISOString(),
              updatedAt: new Date().toISOString()
            });
          }
        });

        // Ensure Subject Master
        self.db.ref('subjects_master').once('value').then(snap => {
          if (!snap.exists()) {
            const subData = {};
            DEFAULT_SUBJECTS.forEach(s => { subData[s.code] = s; });
            self.db.ref('subjects_master').set(subData);
          }
        });

        // Live database-only listeners to hydrate global caches from Firebase RTDB
        self.db.ref('teachers_master').on('value', snap => {
          const data = snap.val() || {};
          window.facultyNames = Object.values(data)
            .filter(t => t && t.name && t.isActive !== false)
            .map(t => String(t.name).trim().toUpperCase())
            .sort((a, b) => a.localeCompare(b, 'en'));
        });

        self.db.ref('settings/teacherNames').on('value', snap => {
          const data = snap.val() || {};
          window.teacherNames = data;
          window.teachers = data;
        });

        self.db.ref('settings/students').on('value', snap => {
          window.students = snap.val() || {};
        });

        resolve(true);
      });
    },
    // =========================================================================
    // 10. SHARED NEAT PUBLICATION-GRADE A4 REPORT PRINT UTILITY
    // =========================================================================
    printHtmlReport: function (title, subtitle, htmlContent, orientation) {
      if (!htmlContent || !String(htmlContent).trim()) {
        alert('Please generate a report first before printing.');
        return;
      }
      const pageDir = orientation === 'portrait' ? 'portrait' : 'landscape';

      // Clean & normalize cloned DOM so screen inline styles never break print alignment
      const sandbox = document.createElement('div');
      sandbox.innerHTML = String(htmlContent);

      // Remove interactive & duplicate web-only elements
      sandbox.querySelectorAll('button, input, select, textarea, .no-print, .search-bar, .filter-bar, .view-toggle-group, tr.school-name-row').forEach(el => {
        el.parentNode && el.parentNode.removeChild(el);
      });

      // Preserve table cell text alignment before clearing messy inline style clutter
      sandbox.querySelectorAll('th, td').forEach(cell => {
        const align = (cell.style && cell.style.textAlign) ? cell.style.textAlign.toLowerCase() : '';
        if (align === 'left') cell.classList.add('p-left');
        else if (align === 'right') cell.classList.add('p-right');
        else if (align === 'center') cell.classList.add('p-center');

        // Preserve semantic pass/fail/warning color without keeping huge font-size/padding
        const rawStyle = (cell.getAttribute('style') || '').toLowerCase();
        if (rawStyle.includes('success') || rawStyle.includes('16a34a') || rawStyle.includes('059669') || rawStyle.includes('10b981') || rawStyle.includes('5, 150, 105')) {
          cell.classList.add('p-text-pass');
        } else if (rawStyle.includes('danger') || rawStyle.includes('dc2626') || rawStyle.includes('ef4444') || rawStyle.includes('220, 38, 38')) {
          cell.classList.add('p-text-fail');
        } else if (rawStyle.includes('warning') || rawStyle.includes('d97706') || rawStyle.includes('f59e0b') || rawStyle.includes('217, 119, 6')) {
          cell.classList.add('p-text-warn');
        }
        cell.removeAttribute('style');
      });

      // Clean inline colors inside <strong>/<span> inside table cells while keeping semantic colors
      sandbox.querySelectorAll('td strong, td span, td div').forEach(el => {
        const rawStyle = (el.getAttribute('style') || '').toLowerCase();
        if (rawStyle.includes('success') || rawStyle.includes('16a34a') || rawStyle.includes('059669') || rawStyle.includes('10b981') || rawStyle.includes('5, 150, 105')) {
          el.classList.add('p-text-pass');
        } else if (rawStyle.includes('danger') || rawStyle.includes('dc2626') || rawStyle.includes('ef4444') || rawStyle.includes('220, 38, 38')) {
          el.classList.add('p-text-fail');
        } else if (rawStyle.includes('warning') || rawStyle.includes('d97706') || rawStyle.includes('f59e0b') || rawStyle.includes('217, 119, 6')) {
          el.classList.add('p-text-warn');
        } else if (rawStyle.includes('primary') || rawStyle.includes('2563eb') || rawStyle.includes('1d4ed8') || rawStyle.includes('37, 99, 235')) {
          el.classList.add('p-text-accent');
        }
        el.removeAttribute('style');
      });

      // Strip bulky screen inline styles from structural boxes/banners/headings/rows
      sandbox.querySelectorAll('tr, thead, tbody, .subject-report-banner, .class-audit-card, .class-audit-header, .banner-faculty-pill, .report-kpis, .report-kpi-item, .grand-kpi-grid, .grand-kpi-box, .kpi-sub, .kpi-num, .section-title, .section-header-title, .table-responsive-wrapper, .table-wrapper, .podium-box, .podium-card, .topper-card, .modern-card, h3, h4, p').forEach(el => {
        // Keep subtotal/summary row distinction via class before clearing style
        const st = (el.getAttribute('style') || '').toLowerCase();
        if (el.tagName === 'TR' && (st.includes('slate-100') || st.includes('eff6ff') || st.includes('border-top: 2px'))) {
          el.classList.add('p-summary-row');
        }
        el.removeAttribute('style');
      });

      // Clean decorative UI emojis for crisp, uniform formal printing
      const emojiRe = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}]/gu;
      const walker = document.createTreeWalker(sandbox, NodeFilter.SHOW_TEXT, null, false);
      const textNodes = [];
      let tn;
      while ((tn = walker.nextNode())) textNodes.push(tn);
      textNodes.forEach(node => {
        const parent = node.parentElement;
        if (parent && parent.classList && parent.classList.contains('podium-medal')) {
          node.nodeValue = node.nodeValue
            .replace(/🥇/g, 'RANK #1')
            .replace(/🥈/g, 'RANK #2')
            .replace(/🥉/g, 'RANK #3')
            .trim();
        } else {
          node.nodeValue = node.nodeValue.replace(emojiRe, '').replace(/\s{2,}/g, ' ');
        }
      });

      // Auto-tag tables as narrow/wide & preserve colgroup layout
      sandbox.querySelectorAll('table').forEach(tbl => {
        const headerRows = tbl.querySelectorAll('thead tr');
        const lastHdr = headerRows.length ? headerRows[headerRows.length - 1] : null;
        const colCount = lastHdr ? lastHdr.querySelectorAll('th').length : 0;
        if (colCount >= 8) tbl.classList.add('p-table-wide');
        else tbl.classList.add('p-table-std');
        if (tbl.querySelector('colgroup')) tbl.classList.add('p-fixed');
        tbl.removeAttribute('style');
      });

      // Convert Subject Teacher banner into clean print meta bar (avoid redundant huge header)
      sandbox.querySelectorAll('.subject-report-banner').forEach(b => {
        b.className = 'p-info-strip';
      });

      const cleanHtml = sandbox.innerHTML;
      const printWin = window.open('', '_blank');
      if (!printWin) {
        alert('Popup blocked! Please allow popups for this site to print reports.');
        return;
      }

      const printedOn = new Date().toLocaleString('en-IN', {
        day: '2-digit', month: 'short', year: 'numeric',
        hour: '2-digit', minute: '2-digit'
      });
      const isPortrait = pageDir === 'portrait';
      const cellPad = isPortrait ? '6px 9px' : '5px 6px';
      const cellFont = isPortrait ? '9.5px' : '8.5px';
      const headFont = isPortrait ? '8.5px' : '7.8px';

      const printDoc = printWin.document;
      printDoc.open();
      printDoc.write(
        '<!DOCTYPE html>' +
        '<html>' +
        '<head>' +
          '<meta charset="UTF-8">' +
          '<title>' + String(title || 'DJHSS Report') + '<' + '/title>' +
          '<style>' +
            '@page { size: A4 ' + pageDir + '; margin: 12mm 12mm 14mm 12mm; }' +
            '* { box-sizing: border-box; -webkit-print-color-adjust: exact; print-color-adjust: exact; }' +
            'html, body { margin: 0; padding: 0; background: #fff; color: #0f172a; font-family: "Segoe UI", "Helvetica Neue", Arial, sans-serif; font-size: 10px; line-height: 1.38; }' +
            '.p-toolbar { background: #0f172a; color: #fff; padding: 10px 18px; display: flex; justify-content: space-between; align-items: center; gap: 12px; position: sticky; top: 0; z-index: 999; }' +
            '.p-toolbar-title { font-size: 12.5px; font-weight: 700; }' +
            '.p-toolbar-actions { display: flex; gap: 8px; }' +
            '.p-btn { border: none; border-radius: 6px; padding: 7px 14px; font-size: 12px; font-weight: 700; cursor: pointer; }' +
            '.p-btn-print { background: #2563eb; color: #fff; }' +
            '.p-btn-close { background: #475569; color: #fff; }' +
            '.p-sheet { max-width: ' + (isPortrait ? '186mm' : '273mm') + '; margin: 14px auto 24px auto; padding: 0; background: #fff; }' +
            '.p-masthead { text-align: center; border-bottom: 2px solid #0f172a; padding-bottom: 8px; margin-bottom: 10px; }' +
            '.p-masthead h1 { margin: 0; font-size: 15.5px; font-weight: 800; letter-spacing: 0.6px; color: #0f172a; text-transform: uppercase; }' +
            '.p-masthead .p-school-sub { margin: 2px 0 0 0; font-size: 9px; color: #475569; font-weight: 600; letter-spacing: 0.3px; }' +
            '.p-report-bar { display: flex; justify-content: space-between; align-items: center; gap: 12px; background: #f1f5f9; border: 1px solid #cbd5e1; border-left: 4px solid #1e3a8a; border-radius: 3px; padding: 7px 11px; margin-bottom: 12px; }' +
            '.p-report-bar .p-bar-title { font-size: 10.5px; font-weight: 800; color: #0f172a; text-transform: uppercase; letter-spacing: 0.3px; }' +
            '.p-report-bar .p-bar-date { font-size: 8.5px; color: #475569; white-space: nowrap; font-weight: 600; }' +
            '.p-info-strip { display: flex; justify-content: space-between; align-items: center; gap: 12px; border: 1px solid #cbd5e1; border-left: 4px solid #047857; background: #f8fafc; border-radius: 3px; padding: 7px 11px; margin: 0 0 12px 0; page-break-inside: avoid; break-inside: avoid; }' +
            '.p-info-strip h3 { margin: 1px 0; font-size: 11.5px; font-weight: 800; color: #0f172a; border: none; padding: 0; }' +
            '.p-info-strip div, .p-info-strip span, .p-info-strip p { margin: 0; font-size: 8.5px; color: #334155; }' +
            '.banner-faculty-pill { background: #e2e8f0; color: #0f172a; border: 1px solid #94a3b8; border-radius: 999px; padding: 3px 10px; font-size: 8.5px; font-weight: 700; white-space: nowrap; }' +
            '.report-kpis, .grand-kpi-grid { display: flex; flex-wrap: nowrap; gap: 8px; margin: 0 0 14px 0; page-break-inside: avoid; break-inside: avoid; }' +
            '.report-kpi-item, .grand-kpi-box { flex: 1 1 0; border: 1px solid #94a3b8; border-top: 3px solid #1e3a8a; border-radius: 3px; padding: 7px 8px; text-align: center; background: #f8fafc; }' +
            '.report-kpi-item .kpi-sub, .grand-kpi-label { font-size: 7.5px; font-weight: 700; color: #475569; text-transform: uppercase; letter-spacing: 0.35px; }' +
            '.report-kpi-item .kpi-num, .grand-kpi-value { font-size: 15px; font-weight: 800; color: #0f172a; margin-top: 3px; line-height: 1.1; font-variant-numeric: tabular-nums; }' +
            '.grand-kpi-sub { font-size: 7.5px; color: #64748b; margin-top: 2px; }' +
            '.report-summary-header { display: flex; flex-wrap: wrap; gap: 14px; justify-content: space-between; background: #f1f5f9; border: 1px solid #94a3b8; border-left: 4px solid #1e3a8a; border-radius: 3px; padding: 8px 12px; margin: 0 0 12px 0; page-break-inside: avoid; break-inside: avoid; }' +
            '.report-summary-header .summary-label { font-size: 7.5px; font-weight: 700; color: #475569; text-transform: uppercase; letter-spacing: 0.3px; }' +
            '.report-summary-header .summary-val { font-size: 12px; font-weight: 800; color: #0f172a; margin-top: 2px; font-variant-numeric: tabular-nums; }' +
            '.section-title, .section-header-title, h3 { font-size: 10.5px; font-weight: 800; color: #0f172a; margin: 14px 0 6px 0; padding-bottom: 3px; border-bottom: 1.5px solid #cbd5e1; text-transform: uppercase; letter-spacing: 0.3px; page-break-after: avoid; break-after: avoid; }' +
            '.class-audit-card { border: 1px solid #475569; border-radius: 3px; margin: 0 0 14px 0; background: #fff; page-break-inside: avoid; break-inside: avoid; overflow: hidden; }' +
            '.class-audit-card > div:first-child:not(.class-audit-header) { padding: 8px 11px; font-weight: 800; color: #0f172a; }' +
            '.class-audit-card .grand-kpi-grid { padding: 0 10px 8px 10px; margin-bottom: 4px; }' +
            '.class-audit-header { background: #1e293b; color: #fff; padding: 6px 10px; display: flex; justify-content: space-between; align-items: center; gap: 8px; }' +
            '.class-audit-header h3 { margin: 0; padding: 0; border: none; color: #fff; font-size: 10px; font-weight: 700; text-transform: none; letter-spacing: 0.1px; }' +
            '.class-audit-badges { display: flex; gap: 6px; align-items: center; flex-wrap: nowrap; }' +
            '.class-audit-pill { border: 1px solid rgba(255,255,255,0.45); padding: 2px 7px; border-radius: 3px; font-size: 8px; color: #fff; font-weight: 600; white-space: nowrap; }' +
            '.table-responsive-wrapper, .table-wrapper { overflow: visible; margin: 0 0 10px 0; padding: 0; border: none; }' +
            'table { width: 100%; border-collapse: collapse; margin: 0 0 12px 0; border: 1px solid #475569; font-variant-numeric: tabular-nums; page-break-inside: auto; }' +
            'table.p-fixed { table-layout: fixed; }' +
            '.class-audit-card table { margin: 0; border: none; }' +
            'thead { display: table-header-group; }' +
            'tr { page-break-inside: avoid; break-inside: avoid; }' +
            'th, td { border: 0.75px solid #cbd5e1; padding: ' + cellPad + '; text-align: center; vertical-align: middle; font-size: ' + cellFont + '; line-height: 1.28; overflow-wrap: break-word; word-wrap: break-word; }' +
            'table.p-table-wide th, table.p-table-wide td { padding: 4.5px 5px; font-size: 8.2px; }' +
            'th { background: #e2e8f0; color: #0f172a; font-weight: 800; font-size: ' + headFont + '; text-transform: uppercase; letter-spacing: 0.25px; border-bottom: 1.5px solid #475569; }' +
            'table.p-table-wide th { font-size: 7.4px; }' +
            'tbody tr:nth-child(even) td { background: #f8fafc; }' +
            'tr.p-summary-row td { background: #eef2f6 !important; font-weight: 800; border-top: 1.5px solid #475569; }' +
            '.p-left, .col-left { text-align: left !important; }' +
            '.p-right { text-align: right !important; }' +
            '.p-center, .col-num, .col-center { text-align: center !important; }' +
            '.col-num { white-space: nowrap; }' +
            '.p-text-pass, .status-pass { color: #047857 !important; font-weight: 700; }' +
            '.p-text-fail, .status-fail { color: #b91c1c !important; font-weight: 700; }' +
            '.p-text-warn { color: #b45309 !important; font-weight: 700; }' +
            '.p-text-accent { color: #1d4ed8 !important; font-weight: 700; }' +
            '.grade-pill, .badge-tag, .badge-grade-a, .badge-grade-b, .badge-grade-c, .badge-grade-d, .badge-fail, .badge-pass { display: inline-block; min-width: 24px; padding: 1.5px 7px; border-radius: 999px; font-size: 8px; font-weight: 800; text-align: center; border: 0.75px solid transparent; }' +
            '.grade-pill.A { background: #d1fae5; color: #065f46; border-color: #6ee7b7; }' +
            '.grade-pill.B { background: #dbeafe; color: #1e40af; border-color: #93c5fd; }' +
            '.grade-pill.C { background: #fef3c7; color: #92400e; border-color: #fcd34d; }' +
            '.grade-pill.D, .grade-pill.Absent { background: #fee2e2; color: #991b1b; border-color: #fca5a5; }' +
            '.podium-box { border: 1px solid #475569; border-radius: 3px; padding: 10px 12px; margin: 0 0 14px 0; background: #fff; page-break-inside: avoid; break-inside: avoid; }' +
            '.podium-title { font-size: 10.5px; font-weight: 800; color: #0f172a; margin: 0 0 8px 0; text-align: center; text-transform: uppercase; letter-spacing: 0.3px; }' +
            '.podium-row, .podium-grid, .podium-container { display: flex; flex-wrap: wrap; gap: 8px; justify-content: center; }' +
            '.podium-card { flex: 1 1 120px; border: 1px solid #94a3b8; border-top: 3px solid #1e3a8a; border-radius: 3px; padding: 8px 10px; text-align: center; background: #f8fafc; page-break-inside: avoid; break-inside: avoid; }' +
            '.podium-medal { font-size: 8.5px; font-weight: 800; color: #1e3a8a; letter-spacing: 0.4px; }' +
            '.podium-name { font-size: 10px; font-weight: 800; color: #0f172a; margin-top: 3px; }' +
            '.podium-meta { font-size: 8px; color: #475569; margin-top: 1px; }' +
            '.podium-score { font-size: 11px; font-weight: 800; color: #047857; margin-top: 3px; }' +
            '.topper-grid, .kpi-grid, .stats-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; margin: 8px 0 12px 0; }' +
            '.topper-card, .kpi-card, .modern-card { border: 1px solid #94a3b8; border-radius: 3px; padding: 8px 10px; background: #fff; page-break-inside: avoid; break-inside: avoid; }' +
            '.topper-card-header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; margin-bottom: 6px; }' +
            '.topper-card-header h3 { margin: 0; padding: 0; border: none; font-size: 9.5px; }' +
            '.topper-card table { margin: 0; }' +
            '.p-signatures { display: flex; justify-content: space-between; gap: 36px; margin-top: 34px; padding-top: 6px; page-break-inside: avoid; break-inside: avoid; }' +
            '.p-sig-box { flex: 1; text-align: center; border-top: 1px solid #334155; padding-top: 5px; font-size: 8.5px; font-weight: 700; color: #334155; text-transform: uppercase; letter-spacing: 0.3px; }' +
            '@media print {' +
              '.p-toolbar { display: none !important; }' +
              '.p-sheet { max-width: none; margin: 0; padding: 0; }' +
            '}' +
          '<' + '/style>' +
        '<' + '/head>' +
        '<body>' +
          '<div class="p-toolbar">' +
            '<div class="p-toolbar-title">' + this.escapeHtml(title || 'DJHSS Report Preview') + ' (' + (isPortrait ? 'A4 Portrait' : 'A4 Landscape') + ')<' + '/div>' +
            '<div class="p-toolbar-actions">' +
              '<button type="button" class="p-btn p-btn-print" onclick="window.print()">Print / Save PDF<' + '/button>' +
              '<button type="button" class="p-btn p-btn-close" onclick="window.close()">Close<' + '/button>' +
            '<' + '/div>' +
          '<' + '/div>' +
          '<div class="p-sheet">' +
            '<div class="p-masthead">' +
              '<h1>Diamond Jubilee Higher Secondary School<' + '/h1>' +
              '<div class="p-school-sub">Gobichettipalayam, Erode District — Academic Examination Report<' + '/div>' +
            '<' + '/div>' +
            '<div class="p-report-bar">' +
              '<div class="p-bar-title">' + this.escapeHtml(subtitle || title || 'Academic Report') + '<' + '/div>' +
              '<div class="p-bar-date">Printed: ' + printedOn + '<' + '/div>' +
            '<' + '/div>' +
            cleanHtml +
            '<div class="p-signatures">' +
              '<div class="p-sig-box">Prepared By / Faculty<' + '/div>' +
              '<div class="p-sig-box">Headmaster / Principal<' + '/div>' +
              '<div class="p-sig-box">Correspondent<' + '/div>' +
            '<' + '/div>' +
          '<' + '/div>' +
        '<' + '/body>' +
        '<' + '/html>'
      );
      printDoc.close();
      printWin.focus();
      setTimeout(() => {
        try { printWin.print(); } catch (e) {}
      }, 450);
    }
  };

  // Expose to global window
  window.DJHSS = DJHSS;

  // Auto-update copyright range (2024–currentYear) on every page load
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => DJHSS.updateCopyrightYears());
  } else {
    DJHSS.updateCopyrightYears();
  }

})(window);
