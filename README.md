# GRIDWATCH GH Backend

## Project Name
GRIDWATCH GH (Community Power Outage Log & Backup Planner)

## Project Overview
This is the backend API for GRIDWATCH GH. It handles user registration/login, profile updates, outage reports, report confirmations, tips/bookmarks, area summaries, advisories, and admin actions. The backend uses Node.js, Express, PostgreSQL, JWT authentication, and cookies for sessions.

## Deployment Links
- Backend (Render): `<ADD_RENDER_BACKEND_LINK_HERE>`
- Frontend (GitHub Pages): `<ADD_GITHUB_PAGES_LINK_HERE>`

## Login Details
- Test User (example): Username: `testuser` | Password: `password123` (create this from the Register page)
- Admin Account: set with backend environment variables
  - `ADMIN_EMAIL=<your-admin-email>`
  - `ADMIN_PASSWORD=<your-admin-password>` (must be at least 12 characters)

Note: The admin account is created/updated when the backend starts. Do not share real passwords in the README.

## Feature Checklist
- [x] User registration and login API
- [x] User profile stores area/neighborhood and preferred backup setup
- [x] User can edit profile details
- [x] API for posting live power status reports (area, status, duration/notes, timestamp)
- [x] API supports searching/filtering reports by area, status, and recency
- [x] Users can confirm/upvote recent reports in their area (one confirmation per user/report)
- [x] Tips API supports filtering/searching and bookmarking tips
- [x] Area summary API returns recent report counts and latest/dominant status for a chosen area
- [x] Admin-only route protection (admin role required)
- [x] Admin can verify or delete false/spam outage reports
- [x] Admin can publish, edit, and delete official safety advisories
- [x] Admin metrics API shows total reports, active outage areas, and registered users

## Installation Instructions (Run Locally)
1. Install Node.js and PostgreSQL.
2. Open the `gridwatch-gh-backend` folder.
3. Create a `.env` file with values like:
   ```env
   PORT=3001
   DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@localhost:5432/gridwatch_db
   JWT_SECRET=your_long_random_secret_here
   DB_SSL=false
   CORS_ORIGINS=http://127.0.0.1:5500,http://localhost:5500
   ADMIN_EMAIL=admin@example.com
   ADMIN_PASSWORD=YourStrongPassword123
   ```
4. Install packages:
   ```bash
   npm install
   ```
5. Start the backend:
   ```bash
   npm start
   ```
6. The API will run on `http://127.0.0.1:3001`.
7. Test the health route: `http://127.0.0.1:3001/api/health`

## AI Accountability & Attribution Log
| AI Tool | What it was used for | What I changed/checked myself |
|---|---|---|
| GitHub Copilot (VS Code) | Helped with debugging backend routes and testing API behavior. | I checked that the routes I created were implemented correctly (auth, reports, tips, admin, and metrics) and fixed issues when needed. |
| GitHub Copilot (VS Code) | Helped with SQL/query ideas and error fixing. | I reviewed the SQL, tested the endpoints, and made sure admin-only actions and login worked properly. |

**Reflection (Personal):** I learned how to build and connect Express routes to a PostgreSQL database and protect admin routes with authentication and role checks. One design choice I fixed was making report confirmation limited to recent reports in the same area, so the confirmation feature is more reliable and matches the project requirement.
