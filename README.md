# GRIDWATCH GH Backend

## Project Name
GRIDWATCH GH (Community Power Outage Log & Backup Planner)

## Project Overview
Express + PostgreSQL API for GRIDWATCH GH. It supports account registration/login (JWT + HttpOnly cookie), user location/backup profiles, community outage reports with search/filtering and confirmations, safety/energy tips with bookmarks, area summaries, admin moderation, advisories, and platform metrics.

## Deployment Link
- Backend (Render Web Service): `<YOUR_RENDER_BACKEND_URL>`
- Frontend (GitHub Pages): `<YOUR_GITHUB_PAGES_URL>`

## Login Details
- Admin (set via environment variables on deploy):
  - Email: `<ADMIN_EMAIL>`
  - Password: `<ADMIN_PASSWORD>`
- Test user (create via Register page) example:
  - Username: `testuser`
  - Password: `password123`

## Feature Checklist
- [x] User registration and login
- [x] User profile with city/suburb/neighborhood and preferred backup setup
- [x] Users can edit profile details
- [x] Post live power status reports (area, status, estimated duration/notes, timestamp)
- [x] Search and filter reports by area, status, and recency
- [x] Confirm/upvote recent reports (one confirmation per user/report)
- [x] Safety & Energy-Saving Tips section with filter/search and bookmarks
- [x] Area summary for a chosen area (last 24h counts + latest/dominant status)
- [x] Admin-only moderation (verify/delete false/spam reports)
- [x] Admin can publish/edit/delete official safety advisories
- [x] Basic platform metrics (total reports, active outage areas, registered users)

## Installation Instructions (Local)
1. Install Node.js 18+ and PostgreSQL.
2. Create a PostgreSQL database.
3. In `gridwatch-gh-backend`, create `.env` (see Environment Variables below).
4. Install and start:
   ```bash
   npm install
   npm start
   ```
5. API runs on `http://127.0.0.1:3001` (or `PORT`).
6. On startup the app applies `schema.sql`, seeds default tips, and seeds/updates the admin account when `ADMIN_EMAIL` and a valid `ADMIN_PASSWORD` (12+ chars) are provided.

## Environment Variables (Render Web Service)
| Variable | Required | Description |
|---|---|---|
| `DATABASE_URL` | Yes | PostgreSQL connection string (Render Postgres Internal/External URL). |
| `JWT_SECRET` | Yes | Secret for signing auth tokens. Use a long random value (32+ chars). |
| `DB_SSL` | Recommended | Set to `require` for hosted Postgres (Render). |
| `CORS_ORIGINS` | Yes (prod) | Comma-separated allowed frontend origins, e.g. `https://<username>.github.io,https://<username>.github.io/<repo>` |
| `ADMIN_EMAIL` | Recommended | Admin login email (seeded/updated on startup). |
| `ADMIN_PASSWORD` | Recommended | Admin password (must be 12+ characters to be seeded). |
| `PORT` | No | Provided by Render automatically. |
| `NODE_ENV` | Recommended | `production` on Render. |
| `DB_SSL_REJECT_UNAUTHORIZED` | No | Leave default `true` unless your DB provider requires otherwise. |

## AI Accountability & Attribution Log
| AI Tool | Task | What I Modified/Verified |
|---|---|---|
| GitHub Copilot / ChatGPT (example) | Boilerplate/debugging ideas for Express routes and SQL queries | Reviewed every route, validated inputs/SQL, tested endpoints, and fixed logic/security issues myself. |

**Reflection (2-3 sentences):** I verified the core flows by running the frontend API tests and backend smoke/HTTP tests against PostgreSQL (register/login, profile update, report post/confirm, tips bookmark, advisory, summary, metrics). I personally fixed deployment/readiness issues such as config-based API URL handling, CORS configuration, and making admin seeding requirements explicit. I reviewed and take responsibility for all submitted code.
