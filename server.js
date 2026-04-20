const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const path = require('path');
const { Pool } = require('pg');
const XLSX = require('xlsx');

const app = express();
const PORT = process.env.PORT || 3000;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false
});

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name VARCHAR(255) NOT NULL,
      username VARCHAR(100) UNIQUE NOT NULL,
      password VARCHAR(255) NOT NULL,
      role VARCHAR(50) NOT NULL,
      status VARCHAR(20) DEFAULT 'Active',
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS inventory (
      id SERIAL PRIMARY KEY,
      inventory_date VARCHAR(50),
      asset_tag VARCHAR(100),
      serial_number VARCHAR(100),
      brand VARCHAR(255),
      type VARCHAR(50),
      year_model VARCHAR(50),
      hostname VARCHAR(100),
      cluster VARCHAR(100),
      area VARCHAR(255),
      status VARCHAR(50) DEFAULT 'Active',
      log TEXT,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS areas (
      id SERIAL PRIMARY KEY,
      building VARCHAR(100) NOT NULL,
      name VARCHAR(255) NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  // Seed default areas
  const areaCount = await pool.query('SELECT COUNT(*) FROM areas');
  if (parseInt(areaCount.rows[0].count) === 0) {
    const defaultAreas = [
      ['Alpha Building','BDO'],['Alpha Building','BDO Insure'],['Alpha Building','BDO Life'],
      ['Alpha Building','Pacsan'],['Alpha Building','BDO Core'],['Alpha Building','Flight Center'],
      ['Alpha Building','Viagogo'],['Alpha Building','Training Room 1'],['Alpha Building','Training Room 2'],
      ['Alpha Building',"Manila Doctor's Hospital"],['Alpha Building','Ignite'],
      ['Beta Building','Grab Support'],['Beta Building','Grab COE'],['Beta Building','Shark Ninja'],
      ['Beta Building','Hallmark'],['Beta Building','ANA'],['Beta Building','AUB'],
      ['Beta Building','Training Room 1 (Beta)']
    ];
    for (const [building, name] of defaultAreas) {
      await pool.query('INSERT INTO areas (building, name) VALUES ($1,$2)', [building, name]);
    }
  }

  // Seed admin
  const existing = await pool.query("SELECT id FROM users WHERE username='admin'");
  if (existing.rows.length === 0) {
    const hash = bcrypt.hashSync('admin123', 10);
    await pool.query(
      'INSERT INTO users (name,username,password,role,status) VALUES ($1,$2,$3,$4,$5)',
      ['System Admin','admin',hash,'Administrator','Active']
    );
  }
}

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));
app.use(session({
  secret: 'inspiro-secret-2024',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 8 * 60 * 60 * 1000 }
}));

function requireAuth(req, res, next) {
  if (!req.session.user) return res.redirect('/');
  next();
}
function requireAdmin(req, res, next) {
  if (!req.session.user || req.session.user.role !== 'Administrator')
    return res.status(403).json({ success: false, message: 'Access denied. Admins only.' });
  next();
}

// PAGE ROUTES
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'login.html')));
app.get('/select-role', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'select-role.html')));
app.get('/dashboard', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'dashboard.html')));
app.get('/areas', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'areas.html')));
app.get('/inventory', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'inventory.html')));
app.get('/create-item', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'create-item.html')));
app.get('/edit-item/:id', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'edit-item.html')));
app.get('/user-management', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'user-management.html')));

// AUTH
app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    const result = await pool.query('SELECT * FROM users WHERE username=$1', [username]);
    if (!result.rows.length) return res.json({ success:false, message:'Username not found.' });
    const user = result.rows[0];
    if (user.status==='Disabled') return res.json({ success:false, message:'Account is disabled. Contact admin.' });
    if (!bcrypt.compareSync(password, user.password)) return res.json({ success:false, message:'Incorrect password.' });
    req.session.user = { id:user.id, name:user.name, username:user.username, role:user.role };
    res.json({ success:true, role:user.role, name:user.name });
  } catch(e) { res.json({ success:false, message:'Server error.' }); }
});

app.post('/api/select-role', requireAuth, (req, res) => {
  const { role } = req.body;
  if (role !== req.session.user.role)
    return res.json({ success:false, message:`Access denied. Your role is "${req.session.user.role}" only.` });
  req.session.user.selectedRole = role;
  res.json({ success:true });
});

app.get('/api/logout', (req, res) => { req.session.destroy(); res.redirect('/'); });
app.get('/api/me', requireAuth, (req, res) => res.json(req.session.user));

// USERS
app.get('/api/users', requireAuth, requireAdmin, async (req, res) => {
  const result = await pool.query('SELECT id,name,username,role,status,created_at FROM users ORDER BY created_at DESC');
  res.json(result.rows);
});
app.post('/api/users', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { name, username, password, role } = req.body;
    if (!name||!username||!password||!role) return res.json({ success:false, message:'All fields required.' });
    const hash = bcrypt.hashSync(password, 10);
    await pool.query('INSERT INTO users (name,username,password,role,status) VALUES ($1,$2,$3,$4,$5)',[name,username,hash,role,'Active']);
    res.json({ success:true });
  } catch(e) {
    if (e.code==='23505') return res.json({ success:false, message:'Username already exists.' });
    res.json({ success:false, message:'Error creating user.' });
  }
});
app.put('/api/users/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { name, username, password, role, status } = req.body;
    if (password && password.trim()!=='') {
      const hash = bcrypt.hashSync(password, 10);
      await pool.query('UPDATE users SET name=$1,username=$2,password=$3,role=$4,status=$5 WHERE id=$6',[name,username,hash,role,status,req.params.id]);
    } else {
      await pool.query('UPDATE users SET name=$1,username=$2,role=$3,status=$4 WHERE id=$5',[name,username,role,status,req.params.id]);
    }
    res.json({ success:true });
  } catch(e) { res.json({ success:false, message:'Error updating user.' }); }
});
app.delete('/api/users/:id', requireAuth, requireAdmin, async (req, res) => {
  if (parseInt(req.params.id)===req.session.user.id) return res.json({ success:false, message:'Cannot delete your own account.' });
  await pool.query('DELETE FROM users WHERE id=$1',[req.params.id]);
  res.json({ success:true });
});

// AREAS
app.get('/api/areas', requireAuth, async (req, res) => {
  const areasResult = await pool.query('SELECT * FROM areas ORDER BY building, name');
  const invResult = await pool.query('SELECT area, status FROM inventory');
  const items = invResult.rows;
  const response = {};
  areasResult.rows.forEach(area => {
    if (!response[area.building]) response[area.building] = [];
    const areaItems = items.filter(i => i.area === area.name);
    response[area.building].push({
      name: area.name,
      inUse: areaItems.filter(i=>i.status==='Active'||i.status==='In Use').length,
      available: areaItems.filter(i=>i.status==='Available').length,
      forDisposal: areaItems.filter(i=>i.status==='For Disposal').length,
      replacement: areaItems.filter(i=>i.status==='Replacement').length,
      total: areaItems.length
    });
  });
  res.json(response);
});

app.post('/api/areas', requireAuth, requireAdmin, async (req, res) => {
  const { building, name } = req.body;
  if (!building||!name) return res.json({ success:false, message:'Building and name required.' });
  const existing = await pool.query('SELECT id FROM areas WHERE building=$1 AND name=$2',[building,name]);
  if (existing.rows.length) return res.json({ success:false, message:'Area already exists.' });
  await pool.query('INSERT INTO areas (building, name) VALUES ($1,$2)',[building,name]);
  res.json({ success:true });
});

app.get('/api/areas/:area/items', requireAuth, async (req, res) => {
  const area = decodeURIComponent(req.params.area);
  const result = await pool.query('SELECT * FROM inventory WHERE area=$1 ORDER BY created_at DESC',[area]);
  res.json(result.rows.map(formatItem));
});

// INVENTORY
function formatItem(row) {
  return {
    id:row.id, inventoryDate:row.inventory_date, assetTag:row.asset_tag,
    serialNumber:row.serial_number, brand:row.brand, type:row.type,
    yearModel:row.year_model, hostname:row.hostname, cluster:row.cluster,
    area:row.area, status:row.status, log:row.log
  };
}
app.get('/api/inventory', requireAuth, async (req, res) => {
  const result = await pool.query('SELECT * FROM inventory ORDER BY created_at DESC');
  res.json(result.rows.map(formatItem));
});
app.get('/api/inventory/:id', requireAuth, async (req, res) => {
  const result = await pool.query('SELECT * FROM inventory WHERE id=$1',[req.params.id]);
  if (!result.rows.length) return res.status(404).json({ success:false, message:'Not found.' });
  res.json(formatItem(result.rows[0]));
});
app.post('/api/inventory', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { assetTag,serialNumber,brand,type,yearModel,hostname,cluster,area,status,log } = req.body;
    const date = new Date().toLocaleDateString('en-US');
    const result = await pool.query(
      `INSERT INTO inventory (inventory_date,asset_tag,serial_number,brand,type,year_model,hostname,cluster,area,status,log) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *`,
      [date,assetTag,serialNumber,brand,type,yearModel,hostname,cluster,area,status||'Active',log]
    );
    res.json({ success:true, item:formatItem(result.rows[0]) });
  } catch(e) { res.json({ success:false, message:'Error saving.' }); }
});
app.put('/api/inventory/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { assetTag,serialNumber,brand,type,yearModel,hostname,cluster,area,status,log,inventoryDate } = req.body;
    const result = await pool.query(
      `UPDATE inventory SET asset_tag=$1,serial_number=$2,brand=$3,type=$4,year_model=$5,hostname=$6,cluster=$7,area=$8,status=$9,log=$10,inventory_date=$11 WHERE id=$12 RETURNING *`,
      [assetTag,serialNumber,brand,type,yearModel,hostname,cluster,area,status,log,inventoryDate,req.params.id]
    );
    res.json({ success:true, item:formatItem(result.rows[0]) });
  } catch(e) { res.json({ success:false, message:'Error updating.' }); }
});
app.delete('/api/inventory/:id', requireAuth, requireAdmin, async (req, res) => {
  await pool.query('DELETE FROM inventory WHERE id=$1',[req.params.id]);
  res.json({ success:true });
});

// STATS
app.get('/api/stats', requireAuth, async (req, res) => {
  const result = await pool.query('SELECT status FROM inventory');
  const inv = result.rows;
  res.json({
    inUse: inv.filter(i=>i.status==='Active'||i.status==='In Use').length,
    forDisposal: inv.filter(i=>i.status==='For Disposal').length,
    replacement: inv.filter(i=>i.status==='Replacement').length,
    total: inv.length
  });
});

// EXPORT
app.get('/api/export', requireAuth, async (req, res) => {
  const result = await pool.query('SELECT * FROM inventory ORDER BY created_at DESC');
  const rows = result.rows.map(i=>({
    'Inventory Date':i.inventory_date,'Asset Tag':i.asset_tag,'Serial Number':i.serial_number,
    'Brand/Model':i.brand,'Type':i.type,'Year/Model':i.year_model,'Hostname':i.hostname,
    'Cluster':i.cluster,'Location':i.area,'Status':i.status,'Log':i.log
  }));
  const wb = XLSX.utils.book_new();
  const ws = XLSX.utils.json_to_sheet(rows);
  XLSX.utils.book_append_sheet(wb, ws, 'Inventory');
  const buf = XLSX.write(wb, { type:'buffer', bookType:'xlsx' });
  res.setHeader('Content-Disposition','attachment; filename=inspiro-inventory.xlsx');
  res.setHeader('Content-Type','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
  res.send(buf);
});

initDB().then(() => {
  app.listen(PORT, () => console.log('\n✅  Inspiro running on port ' + PORT));
}).catch(err => { console.error('DB error:', err); process.exit(1); });
