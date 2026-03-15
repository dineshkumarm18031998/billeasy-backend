// server.js — Bill Easy Backend API
// Deploy this on Railway with PostgreSQL

const express    = require('express');
const { Pool }   = require('pg');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');

const app  = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'billeasy-secret-change-in-production';

app.use(express.json());

// ── DATABASE ──
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
});

// ── AUTH MIDDLEWARE ──
function auth(req, res, next) {
  const header = req.headers['authorization'];
  if (!header) return res.status(401).json({ error: 'No token' });
  const token = header.split(' ')[1];
  try {
    req.store = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

// POST /api/v1/auth/register
app.post('/api/v1/auth/register', async (req, res) => {
  const { username, password, store_name, phone, city } = req.body;
  if (!username || !password || !store_name || !phone)
    return res.status(400).json({ error: 'All fields are required' });
  if (!/^[a-zA-Z0-9_]{3,30}$/.test(username))
    return res.status(400).json({ error: 'Username invalid' });
  try {
    const exists = await pool.query('SELECT id FROM stores WHERE username=$1', [username.toLowerCase()]);
    if (exists.rows.length) return res.status(409).json({ error: 'Username already taken' });
    const hash = await bcrypt.hash(password, 10);
    const result = await pool.query(
      'INSERT INTO stores (username,password_hash,store_name,phone,city) VALUES($1,$2,$3,$4,$5) RETURNING id,username,store_name,phone,city',
      [username.toLowerCase(), hash, store_name, phone, city || '']
    );
    const store = result.rows[0];
    const token = jwt.sign({ id: store.id, username: store.username }, JWT_SECRET, { expiresIn: '90d' });
    res.json({ token, store });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

// POST /api/v1/auth/login
app.post('/api/v1/auth/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password)
    return res.status(400).json({ error: 'Username and password required' });
  try {
    const result = await pool.query('SELECT * FROM stores WHERE username=$1', [username.toLowerCase()]);
    const store  = result.rows[0];
    if (!store) return res.status(401).json({ error: 'Wrong credentials' });
    const ok = await bcrypt.compare(password, store.password_hash);
    if (!ok) return res.status(401).json({ error: 'Wrong credentials' });
    const token = jwt.sign({ id: store.id, username: store.username }, JWT_SECRET, { expiresIn: '90d' });
    const { password_hash, ...safeStore } = store;
    res.json({ token, store: safeStore });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

// GET /api/v1/dashboard
app.get('/api/v1/dashboard', auth, async (req, res) => {
  try {
    const sid   = req.store.id;
    const today = new Date().toISOString().split('T')[0];
    const result = await pool.query(`
      SELECT
        COUNT(*) FILTER (WHERE status='active') AS active_count,
        COUNT(*) FILTER (WHERE status='active' AND expected_return < $2) AS overdue_count,
        COUNT(*) FILTER (WHERE status='returned') AS returned_count
      FROM rentals WHERE store_id=$1
    `, [sid, today]);
    const row = result.rows[0];
    res.json({
      active_count:   parseInt(row.active_count),
      overdue_count:  parseInt(row.overdue_count),
      returned_count: parseInt(row.returned_count),
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

// GET /api/v1/customers
app.get('/api/v1/customers', auth, async (req, res) => {
  try {
    const sid       = req.store.id;
    const customers = await pool.query('SELECT * FROM customers WHERE store_id=$1 ORDER BY name', [sid]);
    const result    = [];
    for (const c of customers.rows) {
      const rentals = await pool.query(`
        SELECT r.id, r.rent_date, r.status, r.deposit_amount, r.damage_charge,
               r.actual_return, cu.discount_pct,
               COALESCE(json_agg(json_build_object(
                 'name', i.name, 'quantity', ri.quantity, 'rate', ri.rate_snapshot
               )) FILTER (WHERE ri.id IS NOT NULL), '[]') AS items
        FROM rentals r
        LEFT JOIN rental_items ri ON ri.rental_id = r.id
        LEFT JOIN items i ON i.id = ri.item_id
        LEFT JOIN customers cu ON cu.id = r.customer_id
        WHERE r.customer_id=$1
        GROUP BY r.id, cu.discount_pct
        ORDER BY r.rent_date DESC LIMIT 10
      `, [c.id]);
      const rentalsWithBalance = rentals.rows.map(r => {
        const retDate = r.actual_return || new Date().toISOString().split('T')[0];
        const days    = Math.max(1, Math.ceil((new Date(retDate) - new Date(r.rent_date)) / 86400000));
        let sub = 0;
        (r.items || []).forEach(it => sub += it.quantity * it.rate * days);
        const disc  = r.discount_pct ? Math.round(sub * r.discount_pct / 100) : 0;
        const total = sub - disc + (r.damage_charge || 0);
        const bal   = total - (r.deposit_amount || 0);
        return { ...r, balance_due: bal };
      });
      result.push({ ...c, rentals: rentalsWithBalance });
    }
    res.json(result);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

// POST /api/v1/customers
app.post('/api/v1/customers', auth, async (req, res) => {
  const { name, phone, type, discount_pct } = req.body;
  if (!name || !phone) return res.status(400).json({ error: 'Name and phone required' });
  try {
    const result = await pool.query(
      'INSERT INTO customers (store_id,name,phone,type,discount_pct) VALUES($1,$2,$3,$4,$5) RETURNING *',
      [req.store.id, name.trim(), phone.trim(), type || 'normal', discount_pct || 0]
    );
    res.json(result.rows[0]);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

// DELETE /api/v1/customers/:id
app.delete('/api/v1/customers/:id', auth, async (req, res) => {
  try {
    const result = await pool.query(
      'DELETE FROM customers WHERE id=$1 AND store_id=$2 RETURNING id',
      [req.params.id, req.store.id]
    );
    if (!result.rows.length) return res.status(404).json({ error: 'Not found' });
    res.json({ deleted: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

// GET /api/v1/items
app.get('/api/v1/items', auth, async (req, res) => {
  try {
    const sid    = req.store.id;
    const result = await pool.query(`
      SELECT i.*,
        i.total_stock - COALESCE(
          (SELECT SUM(ri.quantity)
           FROM rental_items ri
           JOIN rentals r ON r.id = ri.rental_id
           WHERE ri.item_id = i.id AND r.status = 'active' AND r.store_id = $1), 0
        ) AS available_stock
      FROM items i
      WHERE i.store_id=$1 AND i.is_active=true
      ORDER BY i.name
    `, [sid]);
    res.json(result.rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

// POST /api/v1/items
app.post('/api/v1/items', auth, async (req, res) => {
  const { name, total_stock, rate_per_day } = req.body;
  if (!name) return res.status(400).json({ error: 'Item name required' });
  try {
    const result = await pool.query(
      'INSERT INTO items (store_id,name,total_stock,rate_per_day) VALUES($1,$2,$3,$4) RETURNING *',
      [req.store.id, name.trim(), total_stock || 1, rate_per_day || 1]
    );
    res.json(result.rows[0]);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

// PUT /api/v1/items/:id
app.put('/api/v1/items/:id', auth, async (req, res) => {
  const { name, total_stock, rate_per_day } = req.body;
  try {
    const result = await pool.query(
      'UPDATE items SET name=$1,total_stock=$2,rate_per_day=$3 WHERE id=$4 AND store_id=$5 RETURNING *',
      [name, total_stock, rate_per_day, req.params.id, req.store.id]
    );
    if (!result.rows.length) return res.status(404).json({ error: 'Not found' });
    res.json(result.rows[0]);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

// DELETE /api/v1/items/:id
app.delete('/api/v1/items/:id', auth, async (req, res) => {
  try {
    const result = await pool.query(
      'UPDATE items SET is_active=false WHERE id=$1 AND store_id=$2 RETURNING id',
      [req.params.id, req.store.id]
    );
    if (!result.rows.length) return res.status(404).json({ error: 'Not found' });
    res.json({ deleted: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

// GET /api/v1/rentals
app.get('/api/v1/rentals', auth, async (req, res) => {
  try {
    const sid        = req.store.id;
    const { status } = req.query;
    const params     = [sid];
    let where        = 'r.store_id=$1';
    if (status) { params.push(status); where += ` AND r.status=$${params.length}`; }
    const result = await pool.query(`
      SELECT
        r.id, r.rent_date, r.expected_return, r.actual_return,
        r.deposit_amount, r.damage_charge, r.damage_note, r.status,
        c.name AS cust_name, c.phone AS cust_phone,
        c.type AS cust_type, c.discount_pct,
        COALESCE(json_agg(json_build_object(
          'id', i.id, 'name', i.name,
          'quantity', ri.quantity, 'rate', ri.rate_snapshot
        )) FILTER (WHERE ri.id IS NOT NULL), '[]') AS items
      FROM rentals r
      JOIN customers c ON c.id = r.customer_id
      LEFT JOIN rental_items ri ON ri.rental_id = r.id
      LEFT JOIN items i ON i.id = ri.item_id
      WHERE ${where}
      GROUP BY r.id, c.name, c.phone, c.type, c.discount_pct
      ORDER BY r.created_at DESC
    `, params);
    const today   = new Date().toISOString().split('T')[0];
    const rentals = result.rows.map(r => {
      const retDate = r.actual_return || today;
      const days    = Math.max(1, Math.ceil((new Date(retDate) - new Date(r.rent_date)) / 86400000));
      let sub = 0;
      (r.items || []).forEach(it => sub += it.quantity * it.rate * days);
      const disc  = r.discount_pct ? Math.round(sub * r.discount_pct / 100) : 0;
      const total = sub - disc + (r.damage_charge || 0);
      const bal   = total - (r.deposit_amount || 0);
      return { ...r, balance_due: bal };
    });
    res.json(rentals);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

// POST /api/v1/rentals
app.post('/api/v1/rentals', auth, async (req, res) => {
  const { customer_id, expected_return, deposit_amount, items } = req.body;
  if (!customer_id || !items || !items.length)
    return res.status(400).json({ error: 'Customer and items required' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const rentalResult = await client.query(
      'INSERT INTO rentals (store_id,customer_id,expected_return,deposit_amount) VALUES($1,$2,$3,$4) RETURNING *',
      [req.store.id, customer_id, expected_return || null, deposit_amount || 0]
    );
    const rental = rentalResult.rows[0];
    for (const it of items) {
      const itemResult = await client.query(
        'SELECT rate_per_day FROM items WHERE id=$1 AND store_id=$2',
        [it.item_id, req.store.id]
      );
      if (!itemResult.rows.length) throw new Error(`Item ${it.item_id} not found`);
      await client.query(
        'INSERT INTO rental_items (rental_id,item_id,quantity,rate_snapshot) VALUES($1,$2,$3,$4)',
        [rental.id, it.item_id, it.quantity, itemResult.rows[0].rate_per_day]
      );
    }
    await client.query('COMMIT');
    res.json({ id: rental.id, ...rental });
  } catch (e) {
    await client.query('ROLLBACK');
    console.error(e);
    res.status(500).json({ error: e.message || 'Server error' });
  } finally {
    client.release();
  }
});

// PATCH /api/v1/rentals/:id/return
app.patch('/api/v1/rentals/:id/return', auth, async (req, res) => {
  const { actual_return, damage_charge, damage_note } = req.body;
  try {
    const result = await pool.query(
      `UPDATE rentals SET status='returned', actual_return=$1, damage_charge=$2, damage_note=$3
       WHERE id=$4 AND store_id=$5 RETURNING *`,
      [
        actual_return || new Date().toISOString().split('T')[0],
        damage_charge || 0,
        damage_note   || '',
        req.params.id,
        req.store.id,
      ]
    );
    if (!result.rows.length) return res.status(404).json({ error: 'Rental not found' });
    res.json(result.rows[0]);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

// PATCH /api/v1/store/password
app.patch('/api/v1/store/password', auth, async (req, res) => {
  const { password } = req.body;
  if (!password || password.length < 4)
    return res.status(400).json({ error: 'Password too short' });
  try {
    const hash = await bcrypt.hash(password, 10);
    await pool.query('UPDATE stores SET password_hash=$1 WHERE id=$2', [hash, req.store.id]);
    res.json({ updated: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

// Health check
app.get('/', (req, res) => res.json({ status: 'ok', app: 'Bill Easy API v1' }));

app.listen(PORT, () => console.log(`Bill Easy API running on port ${PORT}`));
