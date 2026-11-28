
# CipherClassroom
### Cryptography Misuse Demonstrator

CipherClassroom is an interactive web-based Information Security learning platform designed to demonstrate cryptographic algorithms, secure implementation practices, and common cryptographic misuse scenarios.

The application allows users to conduct controlled experiments, observe security vulnerabilities, compare results, and understand the importance of proper cryptographic implementation.

The project combines a React frontend, Node.js backend, independent TypeScript security engine, and SQLite database to provide a complete and locally executable security learning environment.

## 1. Features

### User Authentication and Authorization
- Secure login using username and password
- Three user roles: Administrator, Operator, and Viewer
- Server-side role-based access control
- Session-based authentication with expiration
- CSRF protection and login rate limiting

### Dashboard
- Overview of available experiments
- Completed experiment statistics
- Security warnings and severity indicators
- Navigation to experiments, history, and administration

### Cryptographic Experiments

**1. Classical Ciphers**
- Caesar cipher encryption and decryption
- Classical substitution techniques
- Demonstration of weaknesses in classical encryption
- Security warnings for insecure configurations

**2. Authenticated Encryption**
- AES-256-GCM encryption
- Authentication tag verification
- Detection of modified ciphertext
- Comparison of valid and tampered messages

**3. Hashing and Key Derivation**
- SHA-256 hashing
- PBKDF2-SHA256 key derivation
- Configurable iteration counts
- Evaluation of weak and stronger KDF parameters
- Execution time measurements

**4. Nonce Reuse Demonstration**
- Controlled demonstration of nonce reuse
- Analysis of relationships between encrypted messages
- Comparison with fresh-nonce encryption
- Detection and explanation of security risks

**5. Test Vector Checker**
- Verification against published cryptographic test vectors
- Comparison of expected and actual outputs
- Pass/fail reporting
- Repeatable correctness testing

**6. Avalanche Effect**
- Measurement of changes in SHA-256 outputs
- Bit-level comparison of hash values
- Demonstration of the avalanche property
- Quantitative analysis of changed output bits

### History and Reporting
- Persistent experiment history
- Search and severity-based filtering
- Detailed experiment results and evidence
- JSON report export
- Audit logging of report exports

### Administration
- Administrator-only configuration management
- Adjustable security thresholds
- Configuration change confirmation
- Audit log viewing
- Tracking of important system activities

## 2. Technology Stack

| Component | Technologies |
|-----------|-------------|
| Frontend | React 18, TypeScript, Vite |
| Styling | CSS |
| Icons | Lucide React |
| Backend | Node.js, Express 5, TypeScript |
| Database | SQLite (better-sqlite3) |
| Security Engine | TypeScript, Node.js Web Crypto API |
| Authentication | Server-side sessions, password hashing |
| Testing | Node.js Test Runner, custom engine test harness |
| Development | Visual Studio Code, npm |

The project runs locally without Docker or external paid services.

## 3. Prerequisites

Before running the project, install:

- Node.js version 22.12 or newer
- npm
- Visual Studio Code (recommended)
- Git (optional, for repository management)

Check the installed versions:

```powershell
node -v
npm -v
```

Node.js can be downloaded from:

https://nodejs.org/

Docker is not required.

## 4. Installation and Setup

### Step 1: Open the Project

Clone the repository or download and extract the project ZIP.

Open the extracted project folder in VS Code.

### Step 2: Install Backend Dependencies

Open a terminal in the project root:

```powershell
cd backend
npm install
```

The backend installation also installs and builds the security engine.

### Step 3: Configure the Backend

Inside the backend directory, create the environment file:

```powershell
Copy-Item .env.example .env
```

The default configuration includes:

```env
PORT=3001
DATABASE_PATH=./data/cipherclassroom.db
CORS_ORIGINS=http://localhost:5173
SESSION_HOURS=8
COOKIE_SECURE=false
LOG_REQUESTS=true
```

The `.env` file also supports optional seed-account passwords.

### Step 4: Initialize User Accounts

From the backend directory, execute:

```powershell
npm run seed
```

This creates three initial accounts:

- admin
- operator
- viewer

If seed passwords are not configured, randomly generated passwords are printed once in the terminal.

Save these passwords securely.

Do not commit passwords or environment files to GitHub.

### Step 5: Start the Backend

```powershell
npm run dev
```

The backend runs at:

http://localhost:3001/api

Opening this URL displays the API status and available endpoints.

Keep this terminal running.

### Step 6: Install Frontend Dependencies

Open a second terminal from the project root:

```powershell
cd frontend
npm install
```

### Step 7: Configure Frontend API Mode

Inside the frontend directory, create `.env` from `.env.example`:

```powershell
Copy-Item .env.example .env
```

Set the following values:

```env
VITE_DEMO_MODE=false
VITE_API_BASE_URL=http://localhost:3001/api
```

API mode enables the frontend to communicate with the real backend and security engine.

### Step 8: Start the Frontend

From the frontend directory:

```powershell
npm run dev
```

Open the application at:

http://localhost:5173

Use `localhost` rather than `127.0.0.1` to match the configured origin and session behavior.

### Step 9: Login

Sign in using one of the accounts created during database seeding.

The application is now ready for testing and experimentation.

## 5. User Roles

| Feature | Admin | Operator | Viewer |
|---------|-------|----------|--------|
| Login | Yes | Yes | Yes |
| View Dashboard | Yes | Yes | Yes |
| Run Experiments | Yes | Yes | No |
| View History | Yes | Yes | Yes |
| Export Reports | Yes | Yes | Yes |
| View Audit Logs | Yes | No | No |
| Change Security Policy | Yes | No | No |

All protected permissions are enforced on the backend.

## 6. API Endpoints

Base URL:

```text
http://localhost:3001/api
```

| Method | Endpoint | Purpose |
|--------|----------|---------|
| POST | /auth/login | Authenticate user |
| POST | /auth/logout | End user session |
| GET | /auth/me | Retrieve current session |
| POST | /experiments | Execute an experiment |
| GET | /experiments | Retrieve experiment history |
| GET | /experiments/:id | Retrieve a specific result |
| GET | /admin/audit | Retrieve audit records |
| PATCH | /admin/config | Update security policy |
| GET | /reports/:id/export | Export a sanitized report |

The API uses JSON request and response formats.

Protected state-changing requests use a CSRF token passed through the `X-CSRF-Token` header.

Further endpoint details are documented in:

`docs/API_CONTRACT.md`

## 7. Example Experiment

### Classical Cipher Demonstration

Input:

```text
Plaintext: HELLO
Shift: 3
```

Expected result:

```text
Ciphertext: KHOOR
Status: Completed
Severity: Warning
```

The warning explains that Caesar cipher is unsuitable for modern data protection because its limited key space makes it easy to break.

### Authenticated Encryption Demonstration

Input:

```text
Secret classroom message
```

Expected behavior:

- AES-256-GCM encryption succeeds.
- Valid ciphertext passes authentication.
- Modified ciphertext fails authentication.
- The result explains the importance of integrity protection.

### KDF Security Demonstration

Input:

```text
Text: abc
PBKDF2 Iterations: 1000
```

With the default policy, the system classifies this as critically weak.

Increasing the iteration count to 100000 improves the security classification under the default lab thresholds.

These classifications can change when an administrator updates the policy.

### Nonce Reuse Demonstration

Inputs:

```text
Message 1: HELLO
Message 2: WORLD
```

Expected behavior:

- The engine demonstrates the consequences of nonce reuse.
- It shows the relationship between the messages.
- The misuse is classified as critical.
- A separate fresh-nonce comparison demonstrates the difference.

## 8. Testing and Evaluation

CipherClassroom includes automated testing for the backend and independent security engine.

### Backend Tests

From the backend directory:

```powershell
npm test
```

The documented backend suite contains 47 tests covering:

- Authentication
- Role-based authorization
- Session handling
- CSRF protection
- API validation
- Experiment execution
- Administration
- Frontend-to-backend request compatibility

### Security Engine Unit Tests

From the engine directory:

```powershell
cd engine
npm install
npm test
```

The documented engine suite contains 57 unit tests covering:

- Correct cryptographic operations
- Invalid inputs
- Boundary conditions
- Cryptographic misuse scenarios
- Error handling
- Test-vector correctness

### Security Evaluation

```powershell
npm run evaluate
```

This runs the mandatory evaluation cases and generates:

```text
engine/reports/evaluation-report.md
engine/reports/evaluation-report.json
```

The evaluation covers:

| Test | Description |
|------|-------------|
| T1 | Standard cryptographic test vectors |
| T2 | Ciphertext tampering |
| T3 | Weak password derivation costs |
| T4 | Nonce reuse |
| T5 | Avalanche measurements |
| T6 | Clear misuse warnings |
| T-final | Invalid inputs, authorization, failure handling and recovery |

### Engine Demonstration

```powershell
npm run demo
```

This executes the guided cryptography demonstration directly through the engine.

### Frontend Build Verification

From the frontend directory:

```powershell
npm run build
```

This checks TypeScript compilation and creates the production frontend build.

Test results should be recorded from the current project version before final submission.

## 9. Security Measures

The system includes the following security controls:

- Server-side authentication and authorization
- Password hashing using scrypt with random salts
- Session tokens protected using hashing in storage
- HttpOnly session cookies
- SameSite cookie restrictions
- Session expiration
- CSRF protection
- Login rate limiting
- Server-side input validation
- Parameterized SQLite queries
- Restricted cross-origin requests
- Safe API errors without stack traces
- Append-only audit records
- Controlled administrative policy changes
- Sanitized report exports

The security engine operates only on controlled inputs and does not interact with external targets.

## 10. Database and Audit Logging

SQLite is used for persistent application storage.

The database contains:

- Users
- Sessions
- Experiment results
- Audit events
- Security policy settings

The default database location is:

```text
backend/data/cipherclassroom.db
```

Audit events include:

- Successful and failed login attempts
- Logout
- Experiment execution
- Rejected experiment submissions
- Unauthorized access attempts
- Report exports
- Configuration changes
- Administrative activity

The audit log excludes passwords, session tokens, and unnecessary sensitive input data.

Database triggers prevent updates and deletions of existing audit records.

## 11. Troubleshooting

### Backend Does Not Start

Verify Node.js:

```powershell
node -v
```

Node.js 22.12 or newer is required.

Then run:

```powershell
cd backend
npm install
npm run dev
```

### Frontend Shows Demo Mode

Check `frontend/.env`:

```env
VITE_DEMO_MODE=false
VITE_API_BASE_URL=http://localhost:3001/api
```

Restart the frontend server after changing environment variables.

### Login Fails

Ensure:

- The backend is running.
- The accounts have been seeded.
- The correct username and password are being used.
- The browser is accessing `http://localhost:5173`.

If an account password is lost, reset it from the backend directory:

```powershell
npm run reset-password -- admin
```

Replace `admin` with the required account name.

### API Connection Error

Ensure that both frontend and backend servers are running.

Check:

```text
Frontend: http://localhost:5173
Backend:  http://localhost:3001/api
```

### Dependency Errors

Run `npm install` in the affected component directory.

The backend installation automatically builds its security-engine dependency.

## 12. Limitations

- CipherClassroom is intended for educational and local demonstration purposes.
- Classical ciphers are included for teaching and must not be used to protect real sensitive data.
- Nonce-reuse demonstrations use controlled, locally generated cryptographic material.
- Cryptographic timing measurements vary with hardware and runtime conditions.
- The configured KDF thresholds illustrate security policy decisions and are not universal production recommendations.
- PBKDF2 is used for portability; modern password-storage systems may prefer memory-hard algorithms such as Argon2id.
- The project is not intended as a production cryptographic service or external penetration-testing platform.

## 13. Ethical Considerations

All experiments are performed using controlled or user-provided learning inputs.

The application is designed to illustrate cryptographic weaknesses and encourage secure development practices.

It does not perform attacks against external systems, retrieve third-party secrets, or provide unauthorized access to other services.

## 14. Team Contributions

This project was developed by a three-member team.

**Member A — Backend, Database and Authentication**
- Express API development
- User authentication and role management
- SQLite database integration
- Session and CSRF protection
- Audit logging and administration
- Backend testing

**Member B — Security Engine and Evaluation**
- Cryptographic algorithm implementation
- Misuse detection and security warnings
- Test-vector verification
- Avalanche effect measurements
- Evaluation fixtures
- Engine unit tests

**Member C — Frontend, Reporting and Integration**
- React frontend development
- Dashboard and experiment interfaces
- Authentication UI
- Experiment result visualization
- History and report interfaces
- Administration UI
- API integration and frontend testing

## 15. Conclusion

CipherClassroom provides a practical environment for understanding cryptography and its implementation challenges.

By combining interactive experiments, secure backend design, an independently testable cryptographic engine, explainable results, and persistent audit records, the project demonstrates how secure implementation decisions affect real system behavior.

The goal is to make cryptographic misuse understandable, measurable, and reproducible within a controlled educational environment.

---

**Project:** CipherClassroom — Cryptography Misuse Demonstrator  
**Course:** Information Security  
**Group:** 11  
**Development Environment:** VS Code  
**Deployment:** Local development environment  
**Docker:** Not required
