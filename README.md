# GRIDWATCH GH Backend

## Project Overview
**Project Name:** GRIDWATCH GH (Community Power Outage Log & Backup Planner)

This repository contains the backend API for GRIDWATCH GH. It uses Node.js, Express, and PostgreSQL to manage account registration and login, profile updates, power reports and confirmations, safety tips and bookmarks, area summaries, and official advisories. Admin-only API routes allow administrators to verify or delete reports, manage advisories, and view platform metrics.

Password recovery is manual: a user submits a request, an administrator verifies the user's identity outside the app and approves or rejects the request, then privately shares the one-time reset code. The code expires after 15 minutes. No email service is required. The admin dashboard shows and refreshes pending-request notifications while it is open; users receive inline success or error messages.

## Live Links & Repositories
- **Frontend (GitHub Pages):** https://boredcreator124.github.io/gridwatch-gh-frontend/
- **Backend API (Render):** https://gridwatch-gh-backend-fyly.onrender.com/api
- **Server Health Check:** https://gridwatch-gh-backend-fyly.onrender.com/api/health
- **Frontend Code (GitHub):** https://github.com/boredcreator124/gridwatch-gh-frontend
- **Backend Code (GitHub):** https://github.com/dalkeithtagoe/gridwatch-gh-backend

GitHub Pages hosts the static frontend. The backend API runs on Render.

## Test Login Details
- **Regular user:** Create an account on the website's Register page. For example, register `testuser@example.com` with `password123`, then use those credentials to log in. This is an example, not a pre-created account.
- **Admin:** The admin email and password are set by the project owner using `ADMIN_EMAIL` and `ADMIN_PASSWORD` in the backend environment. The password must be at least 12 characters. Do not publish real deployment passwords in this README.

## Feature Checklist (with ✅ or ❌ for each requirement)
- ✅ User registration, login, and logout API
- ✅ Passwords are hashed with bcrypt before being stored
- ✅ Signed-in users can change their password after providing the current password
- ✅ Users can request a password reset; admins can review, approve, or reject requests
- ✅ Approved reset codes are one-time, hashed in the database, and expire after 15 minutes
- ✅ Admins receive an in-dashboard notification for pending password reset requests
- ✅ User profiles store area/neighborhood and backup setup, and can be updated
- ✅ Power report API supports posting, searching, filtering, and sorting reports
- ✅ Users can confirm reports, with one confirmation per user/report
- ✅ Safety tips are seeded and can be searched, filtered, and bookmarked
- ✅ Area summary API returns recent report information for a selected area
- ✅ Admin-only access control protects moderation, advisory, and metrics routes
- ✅ Admins can verify or delete outage reports
- ✅ Admins can publish, edit, and delete official advisories
- ✅ Admin metrics include total reports, active outage areas, and registered users
- ✅ Database tables are initialized automatically, and a health-check route is available

## How to Run on Your Computer
1. Install Node.js and PostgreSQL, then open the `gridwatch-gh-backend` folder.
2. Create a `.env` file in that folder with your local database and authentication settings:
   ```env
   PORT=3001
   DATABASE_URL=postgresql://YOUR_USERNAME:YOUR_PASSWORD@localhost:5432/gridwatch_db
   JWT_SECRET=replace_with_a_random_secret_at_least_32_characters_long
   DB_SSL=false
   CORS_ORIGINS=http://127.0.0.1:5500,http://localhost:5500,https://boredcreator124.github.io
   ADMIN_EMAIL=admin@example.com
   ADMIN_PASSWORD=replace_with_a_password_at_least_12_characters_long
   ```
   Keep `.env` private and do not commit real passwords or secrets.
3. Install dependencies:
   ```sh
   npm install
   ```
4. Start the server:
   ```sh
   npm start
   ```
5. The API runs at `http://127.0.0.1:3001` by default. Check that the database connection is working at `http://127.0.0.1:3001/api/health`.
6. To use the local API from the frontend, set `window.GRIDWATCH_API_URL` in the frontend's `js/config.js` to `http://127.0.0.1:3001/api`.
7. Password reset requests appear in the admin dashboard. Verify the requester separately before approving, then share the displayed one-time code privately. The user enters that code on the frontend's Reset Password page.

## AI Accountability & Attribution Log
| AI Tool | What it helped with | What I modified or verified myself |
|---|---|---|
| GitHub Copilot (VS Code) | Helped debug backend routes, SQL queries, and API behavior. | I reviewed the routes and queries and tested account, report, tip, advisory, and admin workflows with the frontend. |
| GitHub Copilot (VS Code) | Helped clarify admin access checks and improve project documentation. | I checked that admin-only routes require an admin role and updated this README to reflect the implemented API. |

**Personal Reflection:** I learned how to connect Express routes to a PostgreSQL database and protect administrator actions with role checks. I also resolved and verified issues in the API-to-database flow so submitted user and report data can be stored and retrieved.
