require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, '../web_admin_and_client')));

const JWT_SECRET = process.env.JWT_SECRET || 'free_chat_secret_key_change_me';

// PostgreSQL Pool (Neon.tech)
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false
});

// Auto-initialize tables on startup
const fs = require('fs');
async function initDB() {
  if (!process.env.DATABASE_URL) {
    console.warn('WARNING: DATABASE_URL not set. Set Neon PostgreSQL URL in .env');
    return;
  }
  const sql = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');
  await pool.query(sql);
  console.log('Database tables verified.');
}
initDB().catch(console.error);

// Track connected sockets: userId -> Set of socketIds (supports mobile + web simultaneously)
const onlineUsers = new Map();

function emitToUser(userId, event, data) {
  const sockets = onlineUsers.get(Number(userId));
  if (sockets) {
    sockets.forEach(sid => io.to(sid).emit(event, data));
  }
}

// --- AUTH ROUTES (GMAIL ONLY) ---
app.post('/api/auth/register', async (req, res) => {
  try {
    const { gmail, password, display_name } = req.body;
    if (!gmail || !gmail.toLowerCase().endsWith('@gmail.com')) {
      return res.status(400).json({ error: 'Only valid @gmail.com addresses are allowed.' });
    }
    const hash = await bcrypt.hash(password, 10);
    const userRes = await pool.query(
      `INSERT INTO users (gmail, password_hash, display_name)
       VALUES ($1, $2, $3) RETURNING id, gmail, display_name, dp_url, role, privacy_last_seen, privacy_dp, privacy_read_receipts`,
      [gmail.toLowerCase().trim(), hash, display_name || gmail.split('@')[0]]
    );
    const user = userRes.rows[0];
    await pool.query('INSERT INTO user_configs (user_id) VALUES ($1)', [user.id]);
    const token = jwt.sign({ id: user.id, gmail: user.gmail, role: user.role }, JWT_SECRET);
    res.json({ token, user });
  } catch (err) {
    if (err.code === '23505') return res.status(400).json({ error: 'Gmail already registered.' });
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { gmail, password } = req.body;
    const userRes = await pool.query('SELECT * FROM users WHERE gmail = $1', [gmail.toLowerCase().trim()]);
    if (userRes.rows.length === 0) return res.status(404).json({ error: 'User not found' });
    const user = userRes.rows[0];
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.status(401).json({ error: 'Invalid password' });

    const cfgRes = await pool.query('SELECT * FROM user_configs WHERE user_id = $1', [user.id]);
    const token = jwt.sign({ id: user.id, gmail: user.gmail, role: user.role }, JWT_SECRET);
    delete user.password_hash;
    res.json({ token, user, config: cfgRes.rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- USER PRIVACY & PROFILE SETTINGS ---
app.put('/api/users/:id/privacy', async (req, res) => {
  try {
    const { privacy_last_seen, privacy_dp, privacy_read_receipts, dp_url, display_name } = req.body;
    const result = await pool.query(
      `UPDATE users SET
        privacy_last_seen = COALESCE($1, privacy_last_seen),
        privacy_dp = COALESCE($2, privacy_dp),
        privacy_read_receipts = COALESCE($3, privacy_read_receipts),
        dp_url = COALESCE($4, dp_url),
        display_name = COALESCE($5, display_name)
       WHERE id = $6 RETURNING id, gmail, display_name, dp_url, privacy_last_seen, privacy_dp, privacy_read_receipts`,
      [privacy_last_seen, privacy_dp, privacy_read_receipts, dp_url, display_name, req.params.id]
    );
    io.emit('user_profile_updated', result.rows[0]);
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Get Users List (Applying User-Based Privacy Filters for DP & Last Seen)
app.get('/api/users', async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT u.id, u.gmail, u.display_name, u.dp_url, u.is_online, u.last_seen,
              u.privacy_last_seen, u.privacy_dp, u.privacy_read_receipts,
              c.only_msg, c.allow_call, c.allow_media, c.allow_voice_note, c.allow_location
       FROM users u LEFT JOIN user_configs c ON u.id = c.user_id ORDER BY u.id ASC`
    );
    const isAdmin = req.query.admin === 'true';
    const sanitized = result.rows.map(u => {
      if (isAdmin) return u;
      return {
        ...u,
        dp_url: u.privacy_dp === 'nobody' ? '' : u.dp_url,
        last_seen: u.privacy_last_seen === 'nobody' ? null : u.last_seen,
        is_online: u.privacy_last_seen === 'nobody' ? false : u.is_online
      };
    });
    res.json(sanitized);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Get Chat History
app.get('/api/messages/:user1/:user2', async (req, res) => {
  try {
    const { user1, user2 } = req.params;
    const msgs = await pool.query(
      `SELECT * FROM messages
       WHERE (sender_id = $1 AND receiver_id = $2) OR (sender_id = $2 AND receiver_id = $1)
       ORDER BY created_at ASC`,
      [user1, user2]
    );
    res.json(msgs.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- ADMIN PANEL APIs ---
app.post('/api/admin/config/:userId', async (req, res) => {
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
    // Push live config update to user's mobile & web apps immediately
    emitToUser(req.params.userId, 'config_updated', config);
    res.json(config);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Auto-Reply Rules CRUD
app.get('/api/admin/auto-replies', async (req, res) => {
  try {
    const rules = await pool.query(
      `SELECT r.*, u.gmail as target_gmail FROM auto_reply_rules r
       LEFT JOIN users u ON r.target_user_id = u.id ORDER BY r.id DESC`
    );
    res.json(rules.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin/auto-replies', async (req, res) => {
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

app.delete('/api/admin/auto-replies/:id', async (req, res) => {
  try {
    await pool.query('DELETE FROM auto_reply_rules WHERE id = $1', [req.params.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- REAL-TIME SOCKET.IO ENGINE ---
io.on('connection', (socket) => {
  socket.on('register_socket', async (userId) => {
    const uid = Number(userId);
    socket.userId = uid;
    if (!onlineUsers.has(uid)) onlineUsers.set(uid, new Set());
    onlineUsers.get(uid).add(socket.id);

    await pool.query('UPDATE users SET is_online = TRUE WHERE id = $1', [uid]);
    io.emit('presence_update', { userId: uid, is_online: true });
  });

  socket.on('send_message', async (data) => {
    try {
      const { sender_id, receiver_id, msg_type, content, media_url } = data;
      // Check sender's admin config before allowing non-text messages
      const cfgRes = await pool.query('SELECT * FROM user_configs WHERE user_id = $1', [sender_id]);
      const cfg = cfgRes.rows[0];
      if (cfg && cfg.only_msg && msg_type !== 'text') {
        return socket.emit('error_msg', 'Admin has restricted your account to text messages only.');
      }

      const saved = await pool.query(
        `INSERT INTO messages (sender_id, receiver_id, msg_type, content, media_url, status)
         VALUES ($1, $2, $3, $4, $5, 'sent') RETURNING *`,
        [sender_id, receiver_id, msg_type || 'text', content, media_url || '']
      );
      const msg = saved.rows[0];

      // Deliver to receiver & sync sender's other devices (Web + Mobile)
      emitToUser(receiver_id, 'new_message', msg);
      emitToUser(sender_id, 'new_message', msg);

      // --- AUTO-REPLY ENGINE (Matches Admin Table Rules Silently) ---
      if ((msg_type || 'text') === 'text') {
        const rulesRes = await pool.query(
          `SELECT * FROM auto_reply_rules
           WHERE is_active = TRUE AND (target_user_id IS NULL OR target_user_id = $1)`,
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

  // Read Receipts (Respects User Privacy Setting)
  socket.on('mark_read', async ({ reader_id, sender_id }) => {
    const uRes = await pool.query('SELECT privacy_read_receipts FROM users WHERE id = $1', [reader_id]);
    const allowReceipts = uRes.rows[0]?.privacy_read_receipts ?? true;
    await pool.query(
      `UPDATE messages SET status = 'read' WHERE sender_id = $1 AND receiver_id = $2 AND status != 'read'`,
      [sender_id, reader_id]
    );
    if (allowReceipts) {
      emitToUser(sender_id, 'messages_read', { by_user_id: reader_id });
    }
  });

  // Free WebRTC Signaling (Uses Free Google STUN Servers)
  socket.on('webrtc_signal', (data) => {
    emitToUser(data.to_user_id, 'webrtc_signal', {
      from_user_id: socket.userId,
      signal: data.signal,
      call_type: data.call_type
    });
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
server.listen(PORT, () => console.log(`Server running on port ${PORT}`));
