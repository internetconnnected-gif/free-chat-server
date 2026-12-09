require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const os = require('os');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: '*' },
  maxHttpBufferSize: 15 * 1024 * 1024
});

app.use(cors());
app.use(express.json({ limit: '20mb' }));
app.use(express.static(path.join(__dirname, '../web_admin_and_client')));

const JWT_SECRET = process.env.JWT_SECRET || 'gk_messenger_secret_key';
// Default Admin Password (can also be overridden via Render ENV variable ADMIN_PASSWORD)
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'gkadmin@2026';

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false
});

let lastDbError = null;

async function initDB() {
  if (!process.env.DATABASE_URL) {
    lastDbError = 'DATABASE_URL environment variable is missing on Render.';
    return;
  }
  try {
    const sql = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');
    await pool.query(sql);
    await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS username VARCHAR(50) UNIQUE;`).catch(() => {});
    await pool.query(`UPDATE users SET username = SPLIT_PART(gmail, '@', 1) || id WHERE username IS NULL;`).catch(() => {});
    await pool.query(`ALTER TABLE messages ADD COLUMN IF NOT EXISTS reply_to_id INTEGER NULL;`).catch(() => {});
    await pool.query(`ALTER TABLE messages ADD COLUMN IF NOT EXISTS reply_preview TEXT DEFAULT '';`).catch(() => {});
    await pool.query(`ALTER TABLE messages ADD COLUMN IF NOT EXISTS is_edited BOOLEAN DEFAULT FALSE;`).catch(() => {});
    await pool.query(`ALTER TABLE messages ADD COLUMN IF NOT EXISTS deleted_for INTEGER[] DEFAULT '{}';`).catch(() => {});
    await pool.query(`ALTER TABLE call_logs ADD COLUMN IF NOT EXISTS deleted_for INTEGER[] DEFAULT '{}';`).catch(() => {});
    lastDbError = null;
    console.log('GK Messenger v13 Secure Admin Database verified.');
  } catch (err) {
    lastDbError = err.message;
    console.error('DB Init Error:', err.message);
  }
}
initDB();

// Middleware to protect Admin routes
function requireAdmin(req, res, next) {
  const authHeader = req.headers['authorization'] || '';
  const token = authHeader.replace('Bearer ', '').trim();
  if (!token) return res.status(401).json({ error: 'Admin password login required.' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (decoded.role !== 'superadmin') return res.status(403).json({ error: 'Invalid admin token.' });
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Session expired. Please unlock Admin Panel again.' });
  }
}

// Admin Login Endpoint
app.post('/api/admin/login', (req, res) => {
  const { password } = req.body;
  if (!password || password !== ADMIN_PASSWORD) {
    return res.status(401).json({ error: 'Wrong Admin Password!' });
  }
  const token = jwt.sign({ role: 'superadmin' }, JWT_SECRET, { expiresIn: '24h' });
  res.json({ token, message: 'Admin unlocked' });
});

// Admin System Health + Render RAM + Neon PostgreSQL Storage Endpoint
app.get('/api/admin/system-health', requireAdmin, async (req, res) => {
  const problems = [];
  let dbConnected = false;
  let dbSizeBytes = 0;
  let dbSizePretty = '0 MB';
  const dbLimitMB = 512; // Neon Free Tier 512 MB limit
  let totalUsers = 0;
  let totalMessages = 0;
  let totalCalls = 0;

  try {
    const start = Date.now();
    const sizeRes = await pool.query(`SELECT pg_database_size(current_database())::bigint AS bytes, pg_size_pretty(pg_database_size(current_database())) AS pretty`);
    const dbLatencyMs = Date.now() - start;
    dbConnected = true;
    dbSizeBytes = Number(sizeRes.rows[0].bytes || 0);
    dbSizePretty = sizeRes.rows[0].pretty || '0 MB';

    const counts = await pool.query(`
      SELECT
        (SELECT COUNT(*)::int FROM users) AS users,
        (SELECT COUNT(*)::int FROM messages) AS msgs,
        (SELECT COUNT(*)::int FROM call_logs) AS calls
    `);
    totalUsers = counts.rows[0].users;
    totalMessages = counts.rows[0].msgs;
    totalCalls = counts.rows[0].calls;

    if (dbLatencyMs > 2000) {
      problems.push(`Database response is slow (${dbLatencyMs} ms).`);
    }
  } catch (err) {
    dbConnected = false;
    problems.push(`PostgreSQL Database Error: ${err.message}`);
  }

  if (lastDbError) {
    problems.push(`Database Init Warning: ${lastDbError}`);
  }

  // Render Free Instance Memory (512 MB limit)
  const mem = process.memoryUsage();
  const renderRssMB = +(mem.rss / (1024 * 1024)).toFixed(1);
  const renderLimitMB = 512;
  const renderPercent = Math.min(100, +((renderRssMB / renderLimitMB) * 100).toFixed(1));

  const dbUsedMB = +(dbSizeBytes / (1024 * 1024)).toFixed(2);
  const dbPercent = Math.min(100, +((dbUsedMB / dbLimitMB) * 100).toFixed(1));

  if (dbPercent >= 85) {
    problems.push(`Database Storage Critical: ${dbPercent}% full (${dbUsedMB} MB / ${dbLimitMB} MB). Clear old media/messages.`);
  } else if (dbPercent >= 70) {
    problems.push(`Database Storage Warning: ${dbPercent}% used (${dbUsedMB} MB / ${dbLimitMB} MB).`);
  }

  if (renderPercent >= 85) {
    problems.push(`Render Server RAM High: ${renderPercent}% used (${renderRssMB} MB / ${renderLimitMB} MB).`);
  }

  const isStorageFull = dbPercent >= 85 || renderPercent >= 85;
  const hasProblem = problems.length > 0;

  res.json({
    status: isStorageFull ? 'critical' : (hasProblem ? 'warning' : 'good'),
    is_storage_full: isStorageFull,
    has_problem: hasProblem,
    problems,
    render: {
      ram_used_mb: renderRssMB,
      ram_limit_mb: renderLimitMB,
      ram_percent: renderPercent,
      uptime_sec: Math.floor(process.uptime()),
      node_version: process.version
    },
    database: {
      connected: dbConnected,
      used_mb: dbUsedMB,
      limit_mb: dbLimitMB,
      pretty: dbSizePretty,
      percent: dbPercent,
      total_users: totalUsers,
      total_messages: totalMessages,
      total_calls: totalCalls
    },
    online_users_count: onlineUsers.size
  });
});

const onlineUsers = new Map();
const activeRingingCalls = new Map();

function emitToUser(userId, event, data) {
  const sockets = onlineUsers.get(Number(userId));
  if (sockets) {
    sockets.forEach(sid => io.to(sid).emit(event, data));
  }
}

app.post('/api/auth/register', async (req, res) => {
  try {
    const { gmail, username, password, display_name } = req.body;
    if (!gmail || !gmail.toLowerCase().endsWith('@gmail.com')) {
      return res.status(400).json({ error: 'Only valid @gmail.com addresses are allowed.' });
    }
    const cleanUsername = (username || gmail.split('@')[0]).toLowerCase().replace(/[^a-z0-9._]/g, '');
    if (cleanUsername.length < 3) {
      return res.status(400).json({ error: 'Username must be at least 3 characters.' });
    }
    const hash = await bcrypt.hash(password, 10);
    const userRes = await pool.query(
      `INSERT INTO users (gmail, username, password_hash, display_name)
       VALUES ($1, $2, $3, $4)
       RETURNING id, gmail, username, display_name, dp_url, about_text, role, privacy_last_seen, privacy_dp, privacy_read_receipts`,
      [gmail.toLowerCase().trim(), cleanUsername, hash, display_name || cleanUsername]
    );
    const user = userRes.rows[0];
    await pool.query('INSERT INTO user_configs (user_id) VALUES ($1)', [user.id]);
    const cfgRes = await pool.query('SELECT * FROM user_configs WHERE user_id = $1', [user.id]);
    const token = jwt.sign({ id: user.id, gmail: user.gmail }, JWT_SECRET);
    res.json({ token, user, config: cfgRes.rows[0] });
  } catch (err) {
    if (err.code === '23505') return res.status(400).json({ error: 'Gmail or Username already registered.' });
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { gmail, password } = req.body;
    const identifier = gmail.toLowerCase().trim();
    const userRes = await pool.query('SELECT * FROM users WHERE gmail = $1 OR username = $1', [identifier]);
    if (userRes.rows.length === 0) return res.status(404).json({ error: 'Account not found.' });
    const user = userRes.rows[0];
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.status(401).json({ error: 'Wrong password.' });

    const cfgRes = await pool.query('SELECT * FROM user_configs WHERE user_id = $1', [user.id]);
    const token = jwt.sign({ id: user.id, gmail: user.gmail }, JWT_SECRET);
    delete user.password_hash;
    res.json({ token, user, config: cfgRes.rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/unread/:userId', async (req, res) => {
  try {
    const uid = Number(req.params.userId);
    const result = await pool.query(
      `SELECT COUNT(*)::int AS unread_count, COALESCE(MAX(id), 0)::int AS latest_msg_id
       FROM messages WHERE receiver_id = $1 AND status != 'read' AND NOT ($1 = ANY(deleted_for))`,
      [uid]
    );
    const latestRow = await pool.query(
      `SELECT id, sender_id, msg_type, content FROM messages
       WHERE receiver_id = $1 AND status != 'read' AND NOT ($1 = ANY(deleted_for))
       ORDER BY id DESC LIMIT 1`,
      [uid]
    );
    const pendingCall = activeRingingCalls.get(uid) || null;
    res.json({
      ...result.rows[0],
      latest_sender_id: latestRow.rows[0]?.sender_id || null,
      pending_call: pendingCall
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/users/search', async (req, res) => {
  try {
    const q = (req.query.q || '').toLowerCase().trim().replace(/^@/, '');
    const requesterId = Number(req.query.requesterId || 0);
    if (!q) return res.status(400).json({ error: 'Enter exact Gmail or Username.' });

    const result = await pool.query(
      `SELECT id, gmail, username, display_name, dp_url, about_text, is_online, last_seen,
              privacy_last_seen, privacy_dp
       FROM users WHERE (LOWER(gmail) = $1 OR LOWER(username) = $1) AND id != $2`,
      [q, requesterId]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'No user found with this exact Gmail or Username.' });
    }
    const u = result.rows[0];
    res.json({
      id: u.id,
      gmail: u.gmail,
      username: u.username,
      display_name: u.display_name,
      about_text: u.about_text,
      dp_url: u.privacy_dp === 'nobody' ? '' : u.dp_url,
      is_online: u.privacy_last_seen === 'nobody' ? false : u.is_online,
      last_seen: u.privacy_last_seen === 'nobody' ? null : u.last_seen
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/contacts/add', async (req, res) => {
  try {
    const { owner_id, contact_user_id, saved_name } = req.body;
    await pool.query(
      `INSERT INTO user_contacts (owner_id, contact_user_id, saved_name)
       VALUES ($1, $2, $3)
       ON CONFLICT (owner_id, contact_user_id) DO UPDATE SET saved_name = EXCLUDED.saved_name`,
      [owner_id, contact_user_id, saved_name || null]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/chats/delete', async (req, res) => {
  try {
    const { owner_id, peer_ids } = req.body;
    if (!Array.isArray(peer_ids) || peer_ids.length === 0) return res.json({ success: true });
    await pool.query(`DELETE FROM user_contacts WHERE owner_id = $1 AND contact_user_id = ANY($2::int[])`, [owner_id, peer_ids]);
    await pool.query(
      `UPDATE messages SET deleted_for = array_append(deleted_for, $1)
       WHERE ((sender_id = $1 AND receiver_id = ANY($2::int[])) OR (receiver_id = $1 AND sender_id = ANY($2::int[])))
       AND NOT ($1 = ANY(deleted_for))`,
      [owner_id, peer_ids]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/messages/clear', async (req, res) => {
  try {
    const { user_id, peer_id } = req.body;
    await pool.query(
      `UPDATE messages SET deleted_for = array_append(deleted_for, $1)
       WHERE ((sender_id = $1 AND receiver_id = $2) OR (sender_id = $2 AND receiver_id = $1))
       AND NOT ($1 = ANY(deleted_for))`,
      [user_id, peer_id]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/messages/delete', async (req, res) => {
  try {
    const { user_id, peer_id, message_ids, for_everyone } = req.body;
    if (!Array.isArray(message_ids) || message_ids.length === 0) return res.json({ success: true });
    if (for_everyone) {
      await pool.query(`DELETE FROM messages WHERE id = ANY($1::int[]) AND sender_id = $2`, [message_ids, user_id]);
      emitToUser(peer_id, 'messages_deleted', { message_ids });
      emitToUser(user_id, 'messages_deleted', { message_ids });
    } else {
      await pool.query(
        `UPDATE messages SET deleted_for = array_append(deleted_for, $1)
         WHERE id = ANY($2::int[]) AND NOT ($1 = ANY(deleted_for))`,
        [user_id, message_ids]
      );
    }
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/calls/delete', async (req, res) => {
  try {
    const { user_id, call_ids } = req.body;
    if (!Array.isArray(call_ids) || call_ids.length === 0) return res.json({ success: true });
    await pool.query(
      `UPDATE call_logs SET deleted_for = array_append(deleted_for, $1)
       WHERE id = ANY($2::int[]) AND NOT ($1 = ANY(deleted_for))`,
      [user_id, call_ids]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/chats/:userId', async (req, res) => {
  try {
    const uid = Number(req.params.userId);
    const query = `
      WITH relevant_users AS (
        SELECT contact_user_id AS peer_id, saved_name FROM user_contacts WHERE owner_id = $1
        UNION
        SELECT DISTINCT CASE WHEN sender_id = $1 THEN receiver_id ELSE sender_id END AS peer_id, NULL AS saved_name
        FROM messages WHERE (sender_id = $1 OR receiver_id = $1) AND NOT ($1 = ANY(deleted_for))
      ),
      dedup AS (
        SELECT peer_id, MAX(saved_name) AS saved_name FROM relevant_users GROUP BY peer_id
      )
      SELECT u.id, u.gmail, u.username, COALESCE(d.saved_name, u.display_name) AS display_name,
             u.dp_url, u.about_text, u.is_online, u.last_seen,
             u.privacy_last_seen, u.privacy_dp,
             (SELECT content FROM messages m
              WHERE ((m.sender_id = $1 AND m.receiver_id = u.id) OR (m.sender_id = u.id AND m.receiver_id = $1))
                AND NOT ($1 = ANY(m.deleted_for))
              ORDER BY m.created_at DESC LIMIT 1) AS last_message,
             (SELECT msg_type FROM messages m
              WHERE ((m.sender_id = $1 AND m.receiver_id = u.id) OR (m.sender_id = u.id AND m.receiver_id = $1))
                AND NOT ($1 = ANY(m.deleted_for))
              ORDER BY m.created_at DESC LIMIT 1) AS last_msg_type,
             (SELECT created_at FROM messages m
              WHERE ((m.sender_id = $1 AND m.receiver_id = u.id) OR (m.sender_id = u.id AND m.receiver_id = $1))
                AND NOT ($1 = ANY(m.deleted_for))
              ORDER BY m.created_at DESC LIMIT 1) AS last_msg_time,
             (SELECT COUNT(*) FROM messages m
              WHERE m.sender_id = u.id AND m.receiver_id = $1 AND m.status != 'read' AND NOT ($1 = ANY(m.deleted_for)))::int AS unread_count
      FROM dedup d
      JOIN users u ON u.id = d.peer_id
      ORDER BY last_msg_time DESC NULLS LAST, display_name ASC
    `;
    const result = await pool.query(query, [uid]);
    const filtered = result.rows.map(u => ({
      ...u,
      dp_url: u.privacy_dp === 'nobody' ? '' : u.dp_url,
      last_seen: u.privacy_last_seen === 'nobody' ? null : u.last_seen,
      is_online: u.privacy_last_seen === 'nobody' ? false : u.is_online
    }));
    res.json(filtered);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/calls/:userId', async (req, res) => {
  try {
    const uid = Number(req.params.userId);
    const result = await pool.query(
      `SELECT cl.*,
              CASE WHEN cl.caller_id = $1 THEN r.display_name ELSE c.display_name END AS peer_name,
              CASE WHEN cl.caller_id = $1 THEN r.dp_url ELSE c.dp_url END AS peer_dp,
              CASE WHEN cl.caller_id = $1 THEN 'outgoing' ELSE 'incoming' END AS direction
       FROM call_logs cl
       JOIN users c ON cl.caller_id = c.id
       JOIN users r ON cl.receiver_id = r.id
       WHERE (cl.caller_id = $1 OR cl.receiver_id = $1) AND NOT ($1 = ANY(cl.deleted_for))
       ORDER BY cl.created_at DESC LIMIT 50`,
      [uid]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/users/:id/privacy', async (req, res) => {
  try {
    const { privacy_last_seen, privacy_dp, privacy_read_receipts, dp_url, display_name, about_text } = req.body;
    const result = await pool.query(
      `UPDATE users SET
        privacy_last_seen = COALESCE($1, privacy_last_seen),
        privacy_dp = COALESCE($2, privacy_dp),
        privacy_read_receipts = COALESCE($3, privacy_read_receipts),
        dp_url = COALESCE($4, dp_url),
        display_name = COALESCE($5, display_name),
        about_text = COALESCE($6, about_text)
       WHERE id = $7
       RETURNING id, gmail, username, display_name, dp_url, about_text, privacy_last_seen, privacy_dp, privacy_read_receipts`,
      [privacy_last_seen, privacy_dp, privacy_read_receipts, dp_url, display_name, about_text, req.params.id]
    );
    io.emit('user_profile_updated', result.rows[0]);
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Protected Admin Endpoints
app.get('/api/users', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT u.id, u.gmail, u.username, u.display_name, u.dp_url, u.is_online, u.last_seen,
              u.privacy_last_seen, u.privacy_dp, u.privacy_read_receipts,
              c.only_msg, c.allow_call, c.allow_media, c.allow_voice_note, c.allow_location
       FROM users u LEFT JOIN user_configs c ON u.id = c.user_id ORDER BY u.id ASC`
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/messages/:user1/:user2', async (req, res) => {
  try {
    const u1 = Number(req.params.user1);
    const u2 = Number(req.params.user2);
    const msgs = await pool.query(
      `SELECT * FROM messages
       WHERE ((sender_id = $1 AND receiver_id = $2) OR (sender_id = $2 AND receiver_id = $1))
         AND NOT ($1 = ANY(deleted_for))
       ORDER BY created_at ASC`,
      [u1, u2]
    );
    res.json(msgs.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin/config/:userId', requireAdmin, async (req, res) => {
  try {
    const { only_msg, allow_call, allow_media, allow_voice_note, allow_location } = req.body;
    const updated = await pool.query(
      `UPDATE user_configs SET
        only_msg = $1, allow_call = $2, allow_media = $3,
        allow_voice_note = $4, allow_location = $5, updated_at = NOW()
       WHERE user_id = $6 RETURNING *`,
      [only_msg, allow_call, allow_media, allow_voice_note, allow_location, req.params.userId]
    );
    const config = updated.rows[0];
    emitToUser(req.params.userId, 'config_updated', config);
    res.json(config);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/admin/auto-replies', requireAdmin, async (req, res) => {
  try {
    const rules = await pool.query(
      `SELECT r.*, u.gmail as target_gmail, u.username as target_username FROM auto_reply_rules r
       LEFT JOIN users u ON r.target_user_id = u.id ORDER BY r.id DESC`
    );
    res.json(rules.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin/auto-replies', requireAdmin, async (req, res) => {
  try {
    const { target_user_id, keyword, match_type, reply_text, delay_seconds } = req.body;
    const inserted = await pool.query(
      `INSERT INTO auto_reply_rules (target_user_id, keyword, match_type, reply_text, delay_seconds)
       VALUES ($1, $2, $3, $4, $5) RETURNING *`,
      [target_user_id || null, keyword.trim(), match_type || 'contains', reply_text, delay_seconds || 2]
    );
    res.json(inserted.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/admin/auto-replies/:id', requireAdmin, async (req, res) => {
  try {
    await pool.query('DELETE FROM auto_reply_rules WHERE id = $1', [req.params.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

io.on('connection', (socket) => {
  socket.on('register_socket', async (userId) => {
    const uid = Number(userId);
    socket.userId = uid;
    if (!onlineUsers.has(uid)) onlineUsers.set(uid, new Set());
    onlineUsers.get(uid).add(socket.id);
    await pool.query('UPDATE users SET is_online = TRUE WHERE id = $1', [uid]);
    io.emit('presence_update', { userId: uid, is_online: true });

    if (activeRingingCalls.has(uid)) {
      socket.emit('incoming_call', activeRingingCalls.get(uid));
    }
  });

  socket.on('typing', ({ sender_id, receiver_id, is_typing }) => {
    emitToUser(receiver_id, 'peer_typing', { user_id: sender_id, is_typing });
  });

  socket.on('call_user', async ({ caller_id, caller_name, caller_username, caller_dp, receiver_id, call_type, offer }) => {
    try {
      const cfgRes = await pool.query('SELECT * FROM user_configs WHERE user_id = $1', [caller_id]);
      const cfg = cfgRes.rows[0];
      if (cfg && (cfg.only_msg || !cfg.allow_call)) {
        return socket.emit('call_error', 'Calls are disabled for your account by Admin.');
      }

      let uName = caller_username;
      if (!uName) {
        const uRow = await pool.query('SELECT username FROM users WHERE id = $1', [caller_id]);
        uName = uRow.rows[0]?.username || 'user';
      }

      const logRes = await pool.query(
        `INSERT INTO call_logs (caller_id, receiver_id, call_type, status) VALUES ($1, $2, $3, 'missed') RETURNING id`,
        [caller_id, receiver_id, call_type || 'audio']
      );
      const callId = logRes.rows[0].id;

      const payload = {
        call_id: callId,
        caller_id: Number(caller_id),
        caller_name,
        caller_username: uName,
        caller_dp: caller_dp || '',
        call_type: call_type || 'audio',
        offer,
        created_at: Date.now()
      };

      activeRingingCalls.set(Number(receiver_id), payload);
      setTimeout(() => {
        if (activeRingingCalls.get(Number(receiver_id))?.call_id === callId) {
          activeRingingCalls.delete(Number(receiver_id));
        }
      }, 45000);

      emitToUser(receiver_id, 'incoming_call', payload);
    } catch (err) {
      console.error('call_user error:', err);
    }
  });

  socket.on('call_ringing_ack', ({ caller_id, call_id }) => {
    emitToUser(caller_id, 'call_ringing', { call_id });
  });

  socket.on('answer_call', async ({ call_id, caller_id, answer }) => {
    if (socket.userId) activeRingingCalls.delete(Number(socket.userId));
    if (call_id) await pool.query(`UPDATE call_logs SET status = 'answered' WHERE id = $1`, [call_id]).catch(() => {});
    emitToUser(caller_id, 'call_answered', { call_id, answer });
  });

  socket.on('reject_call', async ({ call_id, caller_id }) => {
    if (socket.userId) activeRingingCalls.delete(Number(socket.userId));
    if (call_id) await pool.query(`UPDATE call_logs SET status = 'rejected' WHERE id = $1`, [call_id]).catch(() => {});
    emitToUser(caller_id, 'call_rejected', { call_id });
  });

  socket.on('ice_candidate', ({ target_id, candidate }) => {
    emitToUser(target_id, 'ice_candidate', { candidate });
  });

  socket.on('end_call', ({ target_id }) => {
    activeRingingCalls.delete(Number(target_id));
    if (socket.userId) activeRingingCalls.delete(Number(socket.userId));
    emitToUser(target_id, 'call_ended', {});
  });

  socket.on('send_message', async (data) => {
    try {
      const { sender_id, receiver_id, msg_type, content, media_url, reply_to_id, reply_preview } = data;
      const cfgRes = await pool.query('SELECT * FROM user_configs WHERE user_id = $1', [sender_id]);
      const cfg = cfgRes.rows[0];
      if (cfg && cfg.only_msg && (msg_type || 'text') !== 'text') {
        return socket.emit('error_msg', 'Admin has enabled Text-Only mode on your account.');
      }

      const saved = await pool.query(
        `INSERT INTO messages (sender_id, receiver_id, msg_type, content, media_url, reply_to_id, reply_preview, status)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'sent') RETURNING *`,
        [sender_id, receiver_id, msg_type || 'text', content, media_url || '', reply_to_id || null, reply_preview || '']
      );
      const msg = saved.rows[0];

      await pool.query(`INSERT INTO user_contacts (owner_id, contact_user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, [sender_id, receiver_id]);
      await pool.query(`INSERT INTO user_contacts (owner_id, contact_user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, [receiver_id, sender_id]);

      const receiverSockets = onlineUsers.get(Number(receiver_id));
      let finalMsg = msg;
      if (receiverSockets && receiverSockets.size > 0) {
        const upd = await pool.query(
          `UPDATE messages SET status = 'delivered' WHERE id = $1 AND status = 'sent' RETURNING *`,
          [msg.id]
        );
        if (upd.rows.length > 0) {
          finalMsg = upd.rows[0];
        }
      }
      emitToUser(receiver_id, 'new_message', finalMsg);
      emitToUser(sender_id, 'new_message', finalMsg);

      if ((msg_type || 'text') === 'text') {
        const rulesRes = await pool.query(
          `SELECT * FROM auto_reply_rules WHERE is_active = TRUE AND (target_user_id IS NULL OR target_user_id = $1)`,
          [receiver_id]
        );
        const incomingText = content.toLowerCase().trim();
        for (const rule of rulesRes.rows) {
          const kw = rule.keyword.toLowerCase().trim();
          const matched = rule.match_type === 'exact' ? incomingText === kw : incomingText.includes(kw);
          if (matched) {
            setTimeout(async () => {
              const autoSaved = await pool.query(
                `INSERT INTO messages (sender_id, receiver_id, msg_type, content, status)
                 VALUES ($1, $2, 'text', $3, 'sent') RETURNING *`,
                [receiver_id, sender_id, rule.reply_text]
              );
              const autoMsg = autoSaved.rows[0];
              emitToUser(sender_id, 'new_message', autoMsg);
              emitToUser(receiver_id, 'new_message', autoMsg);
            }, (rule.delay_seconds || 2) * 1000);
            break;
          }
        }
      }
    } catch (err) {
      console.error('send_message error:', err);
    }
  });

  socket.on('edit_message', async ({ message_id, sender_id, receiver_id, new_content }) => {
    try {
      const updated = await pool.query(
        `UPDATE messages SET content = $1, is_edited = TRUE WHERE id = $2 AND sender_id = $3 RETURNING *`,
        [new_content, message_id, sender_id]
      );
      if (updated.rows.length > 0) {
        const msg = updated.rows[0];
        emitToUser(receiver_id, 'message_edited', msg);
        emitToUser(sender_id, 'message_edited', msg);
      }
    } catch (err) {
      console.error('edit_message error:', err);
    }
  });

  socket.on('mark_read', async ({ reader_id, sender_id }) => {
    const uRes = await pool.query('SELECT privacy_read_receipts FROM users WHERE id = $1', [reader_id]);
    const allowReceipts = uRes.rows[0]?.privacy_read_receipts ?? true;
    await pool.query(`UPDATE messages SET status = 'read' WHERE sender_id = $1 AND receiver_id = $2 AND status != 'read'`, [sender_id, reader_id]);
    if (allowReceipts) {
      emitToUser(sender_id, 'messages_read', { by_user_id: reader_id });
    }
  });

  socket.on('disconnect', async () => {
    if (socket.userId && onlineUsers.has(socket.userId)) {
      const set = onlineUsers.get(socket.userId);
      set.delete(socket.id);
      if (set.size === 0) {
        onlineUsers.delete(socket.userId);
        await pool.query('UPDATE users SET is_online = FALSE, last_seen = NOW() WHERE id = $1', [socket.userId]);
        io.emit('presence_update', { userId: socket.userId, is_online: false, last_seen: new Date() });
      }
    }
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`GK Messenger v13 Server running on port ${PORT}`));
