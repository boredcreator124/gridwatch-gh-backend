const express = require("express");
const bcrypt = require("bcrypt");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const pool = require("./db");

const app = express();
const JWT_SECRET = process.env.JWT_SECRET;
const COOKIE_NAME = "gridwatch_session";

const REPORT_STATUSES = ["Power On", "Outage", "Low Voltage / Fluctuating"];
const BACKUP_SETUPS = ["Inverter", "Solar", "Power bank", "None", "Other"];

app.use(cors({
  origin: function (origin, callback) {
    if (!origin) {
      return callback(null, true);
    }

    var allowed = (process.env.CORS_ORIGINS || "http://127.0.0.1:5500,http://localhost:5500,https://boredcreator124.github.io")
      .split(",")
      .map(function (item) { return item.trim(); });

    if (allowed.indexOf(origin) !== -1) {
      return callback(null, true);
    }
    if (/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin)) {
      return callback(null, true);
    }
    if (/^https:\/\/[a-z0-9-]+\.github\.io$/i.test(origin)) {
      return callback(null, true);
    }

    return callback(new Error("Origin is not allowed by CORS"));
  },
  credentials: true
}));

app.use(express.json());

function cleanText(value) {
  if (typeof value !== "string") {
    return "";
  }
  return value.trim();
}

function getToken(req) {
  var authHeader = req.get("authorization") || "";
  if (authHeader.startsWith("Bearer ")) {
    return authHeader.slice(7);
  }

  var cookie = req.get("cookie") || "";
  var parts = cookie.split(";");
  for (var i = 0; i < parts.length; i++) {
    var part = parts[i].trim();
    if (part.indexOf(COOKIE_NAME + "=") === 0) {
      return part.slice(COOKIE_NAME.length + 1);
    }
  }

  return "";
}

function makeToken(user) {
  return jwt.sign({ sub: String(user.id) }, JWT_SECRET, { expiresIn: "7d" });
}

function sendUser(res, user, statusCode) {
  var token = makeToken(user);
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/api",
    maxAge: 7 * 24 * 60 * 60 * 1000
  });

  return res.status(statusCode || 200).json({
    token: token,
    user: {
      id: user.id,
      name: user.name,
      username: user.username,
      email: user.email,
      area: user.area,
      backup: user.backup_setup,
      role: user.role
    }
  });
}

function authRequired(req, res, next) {
  var token = getToken(req);
  if (!token || !JWT_SECRET) {
    return res.status(401).json({ error: "Authentication required" });
  }

  try {
    var payload = jwt.verify(token, JWT_SECRET);
    req.userId = payload.sub;
    next();
  } catch (error) {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

function optionalAuth(req, res, next) {
  var token = getToken(req);
  if (!token) {
    return next();
  }

  try {
    var payload = jwt.verify(token, JWT_SECRET);
    req.userId = payload.sub;
    next();
  } catch (error) {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

async function adminOnly(req, res, next) {
  try {
    var result = await pool.query("SELECT role FROM users WHERE id = $1", [req.userId]);
    if (!result.rows[0] || result.rows[0].role !== "admin") {
      return res.status(403).json({ error: "Administrator access required" });
    }
    next();
  } catch (error) {
    next(error);
  }
}

app.get("/api/health", async function (req, res, next) {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "ok" });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/register", async function (req, res, next) {
  try {
    var name = cleanText(req.body.name);
    var username = cleanText(req.body.username).toLowerCase();
    var email = cleanText(req.body.email).toLowerCase();
    var password = req.body.password || "";
    var area = cleanText(req.body.area);
    var backup = cleanText(req.body.backup);

    if (!name || !username || !email || !password || !area || !backup) {
      return res.status(400).json({ error: "Please fill in all the fields." });
    }
    if (password.length < 8) {
      return res.status(400).json({ error: "Password must be at least 8 characters." });
    }
    if (BACKUP_SETUPS.indexOf(backup) === -1) {
      return res.status(400).json({ error: "Please choose a valid backup setup." });
    }

    var existing = await pool.query(
      "SELECT id FROM users WHERE LOWER(username) = $1 OR LOWER(email) = $2",
      [username, email]
    );

    if (existing.rows.length > 0) {
      return res.status(409).json({ error: "That username or email is already in use." });
    }

    var passwordHash = await bcrypt.hash(password, 12);
    var result = await pool.query(
      "INSERT INTO users (name, username, email, password_hash, area, backup_setup) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, name, username, email, area, backup_setup, role",
      [name, username, email, passwordHash, area, backup]
    );

    sendUser(res, result.rows[0], 201);
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/login", async function (req, res, next) {
  try {
    var identifier = cleanText(req.body.username || req.body.identifier || req.body.email).toLowerCase();
    var password = req.body.password || "";

    if (!identifier || !password) {
      return res.status(400).json({ error: "Username/email and password are required." });
    }

    var result = await pool.query(
      "SELECT * FROM users WHERE LOWER(username) = $1 OR LOWER(email) = $1",
      [identifier]
    );
    var user = result.rows[0];

    if (!user) {
      return res.status(401).json({ error: "Username/email or password is incorrect" });
    }

    var match = await bcrypt.compare(password, user.password_hash);
    if (!match) {
      return res.status(401).json({ error: "Username/email or password is incorrect" });
    }

    sendUser(res, user, 200);
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/logout", function (req, res) {
  res.clearCookie(COOKIE_NAME, { path: "/api" });
  res.json({ message: "Logged out" });
});

app.get("/api/auth/me", authRequired, async function (req, res, next) {
  try {
    var result = await pool.query(
      "SELECT id, name, username, email, area, backup_setup, role FROM users WHERE id = $1",
      [req.userId]
    );

    if (!result.rows[0]) {
      return res.status(401).json({ error: "Account not found" });
    }

    var user = result.rows[0];
    res.json({
      user: {
        id: user.id,
        name: user.name,
        username: user.username,
        email: user.email,
        area: user.area,
        backup: user.backup_setup,
        role: user.role
      }
    });
  } catch (error) {
    next(error);
  }
});

app.put("/api/users/me", authRequired, async function (req, res, next) {
  try {
    var name = cleanText(req.body.name);
    var area = cleanText(req.body.area);
    var backup = cleanText(req.body.backup);

    if (!name || !area || !backup) {
      return res.status(400).json({ error: "Please fill in all the fields." });
    }
    if (BACKUP_SETUPS.indexOf(backup) === -1) {
      return res.status(400).json({ error: "Please choose a valid backup setup." });
    }

    var result = await pool.query(
      "UPDATE users SET name = $1, area = $2, backup_setup = $3 WHERE id = $4 RETURNING id, name, username, email, area, backup_setup, role",
      [name, area, backup, req.userId]
    );

    var user = result.rows[0];
    res.json({
      user: {
        id: user.id,
        name: user.name,
        username: user.username,
        email: user.email,
        area: user.area,
        backup: user.backup_setup,
        role: user.role
      }
    });
  } catch (error) {
    next(error);
  }
});

app.get("/api/reports", optionalAuth, async function (req, res, next) {
  try {
    var area = cleanText(req.query.area);
    var status = cleanText(req.query.status);
    var since = cleanText(req.query.since);

    var values = [];
    var where = [];

    if (area) {
      values.push(area);
      where.push("LOWER(r.area) = LOWER($" + values.length + ")");
    }

    if (status) {
      values.push(status);
      where.push("r.status = $" + values.length);
    }

    if (since) {
      values.push(since);
      where.push("r.created_at >= $" + values.length);
    }

    values.push(req.userId || null);
    var userParam = "$" + values.length;

    var sql = "SELECT r.id, r.area, r.status, r.duration, r.notes, r.verified, r.created_at AS \"createdAt\", " +
      "u.id AS \"userId\", u.name AS \"userName\", " +
      "COUNT(c.user_id)::int AS confirmations, " +
      "EXISTS (SELECT 1 FROM report_confirmations rc WHERE rc.report_id = r.id AND rc.user_id = " + userParam + ") AS \"confirmedByCurrentUser\" " +
      "FROM reports r " +
      "JOIN users u ON u.id = r.user_id " +
      "LEFT JOIN report_confirmations c ON c.report_id = r.id ";

    if (where.length > 0) {
      sql += "WHERE " + where.join(" AND ") + " ";
    }

    sql += "GROUP BY r.id, u.id ORDER BY r.created_at DESC";

    var result = await pool.query(sql, values);
    res.json(result.rows);
  } catch (error) {
    next(error);
  }
});

app.post("/api/reports", authRequired, async function (req, res, next) {
  try {
    var area = cleanText(req.body.area);
    var status = cleanText(req.body.status);
    var duration = cleanText(req.body.duration);
    var notes = cleanText(req.body.notes);

    if (!area || REPORT_STATUSES.indexOf(status) === -1) {
      return res.status(400).json({ error: "Please provide a valid area and status." });
    }

    var result = await pool.query(
      "INSERT INTO reports (user_id, area, status, duration, notes) VALUES ($1, $2, $3, $4, $5) RETURNING id, area, status, duration, notes, verified, created_at AS \"createdAt\"",
      [req.userId, area, status, duration, notes]
    );

    res.status(201).json({ report: result.rows[0] });
  } catch (error) {
    next(error);
  }
});

app.post("/api/reports/:id/confirm", authRequired, async function (req, res, next) {
  try {
    var reportId = req.params.id;

    var reportResult = await pool.query("SELECT id, area, created_at FROM reports WHERE id = $1", [reportId]);
    var report = reportResult.rows[0];

    if (!report) {
      return res.status(404).json({ error: "Report not found" });
    }

    var userResult = await pool.query("SELECT area FROM users WHERE id = $1", [req.userId]);
    var user = userResult.rows[0];

    if (!user) {
      return res.status(401).json({ error: "Account not found" });
    }

    if (report.area.toLowerCase() !== user.area.toLowerCase()) {
      return res.status(403).json({ error: "You can only confirm reports in your area" });
    }

    var age = Date.now() - new Date(report.created_at).getTime();
    if (age > 24 * 60 * 60 * 1000) {
      return res.status(400).json({ error: "Only recent reports (last 24 hours) can be confirmed" });
    }

    await pool.query(
      "INSERT INTO report_confirmations (report_id, user_id) VALUES ($1, $2) ON CONFLICT (report_id, user_id) DO NOTHING",
      [reportId, req.userId]
    );

    var countResult = await pool.query(
      "SELECT COUNT(*)::int AS confirmations FROM report_confirmations WHERE report_id = $1",
      [reportId]
    );

    res.json({ reportId: reportId, confirmations: countResult.rows[0].confirmations });
  } catch (error) {
    next(error);
  }
});

app.get("/api/areas/:area/summary", async function (req, res, next) {
  try {
    var area = cleanText(req.params.area);

    var result = await pool.query(
      "SELECT " +
      "COUNT(*)::int AS \"reportsLast24Hours\", " +
      "COUNT(*) FILTER (WHERE status IN ('Outage', 'Low Voltage / Fluctuating'))::int AS \"activeOutagesAndFluctuations\", " +
      "(SELECT status FROM reports WHERE LOWER(area) = LOWER($1) AND created_at >= NOW() - INTERVAL '24 hours' ORDER BY created_at DESC LIMIT 1) AS \"latestStatus\", " +
      "(SELECT status FROM reports WHERE LOWER(area) = LOWER($1) AND created_at >= NOW() - INTERVAL '24 hours' GROUP BY status ORDER BY COUNT(*) DESC, status ASC LIMIT 1) AS \"mostCommonStatus\" " +
      "FROM reports WHERE LOWER(area) = LOWER($1) AND created_at >= NOW() - INTERVAL '24 hours'",
      [area]
    );

    var row = result.rows[0];
    row.area = area;
    res.json(row);
  } catch (error) {
    next(error);
  }
});

app.get("/api/tips", optionalAuth, async function (req, res, next) {
  try {
    var category = cleanText(req.query.category);
    var search = cleanText(req.query.search);
    var bookmarked = req.query.bookmarked === "true";

    if (bookmarked && !req.userId) {
      return res.status(401).json({ error: "Sign in to view bookmarked tips" });
    }

    var values = [];
    var where = [];

    if (category) {
      values.push(category);
      where.push("t.category = $" + values.length);
    }

    if (search) {
      values.push("%" + search + "%");
      where.push("(t.title ILIKE $" + values.length + " OR t.body ILIKE $" + values.length + ")");
    }

    if (bookmarked) {
      values.push(req.userId);
      where.push("EXISTS (SELECT 1 FROM tip_bookmarks b WHERE b.tip_id = t.id AND b.user_id = $" + values.length + ")");
    }

    values.push(req.userId || null);
    var userParam = "$" + values.length;

    var sql = "SELECT t.id, t.category, t.title, t.body, " +
      "EXISTS (SELECT 1 FROM tip_bookmarks b WHERE b.tip_id = t.id AND b.user_id = " + userParam + ") AS bookmarked " +
      "FROM tips t ";

    if (where.length > 0) {
      sql += "WHERE " + where.join(" AND ") + " ";
    }

    sql += "ORDER BY t.category, t.title";

    var result = await pool.query(sql, values);
    res.json(result.rows);
  } catch (error) {
    next(error);
  }
});

app.post("/api/tips/:id/bookmark", authRequired, async function (req, res, next) {
  try {
    var tipId = req.params.id;

    var removed = await pool.query(
      "DELETE FROM tip_bookmarks WHERE user_id = $1 AND tip_id = $2 RETURNING tip_id",
      [req.userId, tipId]
    );

    if (removed.rows.length > 0) {
      return res.json({ bookmarked: false });
    }

    var inserted = await pool.query(
      "INSERT INTO tip_bookmarks (user_id, tip_id) VALUES ($1, $2) ON CONFLICT (user_id, tip_id) DO NOTHING RETURNING tip_id",
      [req.userId, tipId]
    );

    if (inserted.rows.length === 0) {
      return res.status(404).json({ error: "Tip not found" });
    }

    res.json({ bookmarked: true });
  } catch (error) {
    next(error);
  }
});

app.get("/api/advisories", async function (req, res, next) {
  try {
    var area = cleanText(req.query.area);
    var sql = "SELECT id, area, message, created_at AS \"createdAt\", updated_at AS \"updatedAt\" FROM advisories ";
    var values = [];

    if (area) {
      sql += "WHERE area = '' OR LOWER(area) = LOWER($1) ";
      values.push(area);
    }

    sql += "ORDER BY created_at DESC";
    var result = await pool.query(sql, values);
    res.json(result.rows);
  } catch (error) {
    next(error);
  }
});

app.post("/api/advisories", authRequired, adminOnly, async function (req, res, next) {
  try {
    var area = cleanText(req.body.area);
    var message = cleanText(req.body.message);

    if (!message) {
      return res.status(400).json({ error: "Please enter an advisory message." });
    }

    var result = await pool.query(
      "INSERT INTO advisories (area, message, created_by) VALUES ($1, $2, $3) RETURNING id, area, message, created_at AS \"createdAt\", updated_at AS \"updatedAt\"",
      [area, message, req.userId]
    );

    res.status(201).json({ advisory: result.rows[0] });
  } catch (error) {
    next(error);
  }
});

app.put("/api/advisories/:id", authRequired, adminOnly, async function (req, res, next) {
  try {
    var area = cleanText(req.body.area);
    var message = cleanText(req.body.message);

    if (!message) {
      return res.status(400).json({ error: "Please enter an advisory message." });
    }

    var result = await pool.query(
      "UPDATE advisories SET area = $1, message = $2, updated_at = NOW() WHERE id = $3 RETURNING id, area, message, created_at AS \"createdAt\", updated_at AS \"updatedAt\"",
      [area, message, req.params.id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: "Advisory not found" });
    }

    res.json({ advisory: result.rows[0] });
  } catch (error) {
    next(error);
  }
});

app.delete("/api/advisories/:id", authRequired, adminOnly, async function (req, res, next) {
  try {
    var result = await pool.query("DELETE FROM advisories WHERE id = $1 RETURNING id", [req.params.id]);
    if (!result.rows[0]) {
      return res.status(404).json({ error: "Advisory not found" });
    }
    res.json({ message: "Advisory deleted" });
  } catch (error) {
    next(error);
  }
});

app.put("/api/reports/:id/verify", authRequired, adminOnly, async function (req, res, next) {
  try {
    var result = await pool.query(
      "UPDATE reports SET verified = TRUE WHERE id = $1 RETURNING id, verified",
      [req.params.id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: "Report not found" });
    }

    res.json({ report: result.rows[0] });
  } catch (error) {
    next(error);
  }
});

app.delete("/api/reports/:id", authRequired, adminOnly, async function (req, res, next) {
  try {
    var result = await pool.query("DELETE FROM reports WHERE id = $1 RETURNING id", [req.params.id]);
    if (!result.rows[0]) {
      return res.status(404).json({ error: "Report not found" });
    }
    res.json({ message: "Report deleted" });
  } catch (error) {
    next(error);
  }
});

app.get("/api/admin/metrics", authRequired, adminOnly, async function (req, res, next) {
  try {
    var result = await pool.query(
      "SELECT " +
      "(SELECT COUNT(*)::int FROM reports) AS \"totalReports\", " +
      "(SELECT COUNT(*)::int FROM users) AS \"registeredUsers\", " +
      "(SELECT COUNT(DISTINCT LOWER(area))::int FROM reports WHERE status IN ('Outage', 'Low Voltage / Fluctuating') AND created_at >= NOW() - INTERVAL '24 hours') AS \"activeOutageAreas\""
    );

    res.json(result.rows[0]);
  } catch (error) {
    next(error);
  }
});

app.use(function (req, res) {
  res.status(404).json({ error: "Not found" });
});

app.use(function (error, req, res, next) {
  console.error(error.message);
  res.status(500).json({ error: "Internal server error" });
});

module.exports = app;
