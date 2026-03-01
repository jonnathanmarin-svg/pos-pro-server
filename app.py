"""POS PRO v3.0 - Python/Flask Backend - Security & Cash Register Fixed"""
import os, sys, json, uuid, io, math, shutil, time, sqlite3, struct
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, request, jsonify, send_from_directory, send_file, Response
from flask_cors import CORS
import jwt, hashlib, secrets

import database as db

# ============= PASSWORD HELPERS =============
def hash_password(pw):
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 100000).hex()
    return f"{salt}${h}"

def check_password(pw, stored):
    if '$' in stored:
        salt, h = stored.split('$', 1)
        return hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 100000).hex() == h
    return False

# ============= APP SETUP =============
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, 'frontend', 'dist')
BACKUP_DIR = os.path.join(BASE_DIR, 'data', 'backups')
JWT_EXPIRES_H = 12

def get_jwt_secret():
    """Get JWT secret from DB config (unique per installation)"""
    try:
        r = db.fetchone("SELECT valor FROM configuracion WHERE clave='jwt_secret'")
        if r and r['valor']: return r['valor']
    except: pass
    return 'pospro_fallback_' + secrets.token_hex(16)

app = Flask(__name__, static_folder=None)
CORS(app, supports_credentials=True, origins=["*"])
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024

# Initialize database on import (for gunicorn)
db.init_database()

# Rate limiting storage (in-memory)
_login_attempts = {}  # {ip: [timestamp, ...]}

# ============= AUTH HELPERS =============
def make_token(user):
    payload = {
        'id': user['id'], 'username': user['username'],
        'nombre': user['nombre_completo'], 'rol': user['rol'],
        'exp': datetime.now(tz=None) + timedelta(hours=JWT_EXPIRES_H),
        'iat': datetime.now(tz=None).timestamp()
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm='HS256')

def auth_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization', '').replace('Bearer ', '')
        if not token: return jsonify(error='Token requerido'), 401
        try:
            data = jwt.decode(token, get_jwt_secret(), algorithms=['HS256'])
            # Verify user still active
            user = db.fetchone('SELECT id,activo FROM usuarios WHERE id=? AND activo=1', [data['id']])
            if not user: return jsonify(error='Usuario desactivado'), 401
            request.user = data
        except jwt.ExpiredSignatureError: return jsonify(error='Sesion expirada. Inicie sesion nuevamente.'), 401
        except: return jsonify(error='Token invalido'), 403
        return f(*args, **kwargs)
    return decorated

def require_role(*roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if request.user.get('rol') not in roles: return jsonify(error='Sin permisos para esta accion'), 403
            return f(*args, **kwargs)
        return decorated
    return decorator

def rnd(v): return round(float(v or 0))
def fk(v):
    if v is None or v == '' or v == 0 or v == '0' or v == 'null' or v == 'undefined': return None
    try:
        val = int(v)
        return val if val > 0 else None
    except (ValueError, TypeError): return None

def gen_folio(prefix='VTA'):
    d = datetime.now()
    return f"{prefix}-{d.strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"

def log_activity(user_id, accion, detalle=''):
    try:
        ip = request.remote_addr or ''
        db.execute("INSERT INTO log_actividad (usuario_id,accion,detalle,ip_address) VALUES (?,?,?,?)",
            [user_id, accion, detalle, ip])
    except: pass

def check_stock_alerts():
    try:
        low = db.fetchall("SELECT id,nombre,stock,stock_minimo FROM productos WHERE activo=1 AND stock<=stock_minimo")
        for p in low:
            existing = db.fetchone("SELECT id FROM alertas_stock WHERE producto_id=? AND leida=0 AND tipo='stock_bajo'", [p['id']])
            if not existing:
                msg = f"{p['nombre']}: stock {int(p['stock'])} (min: {int(p['stock_minimo'])})"
                db.execute("INSERT INTO alertas_stock (producto_id,tipo,mensaje) VALUES (?,'stock_bajo',?)", [p['id'], msg])
    except: pass

def check_rate_limit(ip, max_attempts=10, window=300):
    """Basic IP-based rate limiting"""
    now = time.time()
    if ip not in _login_attempts: _login_attempts[ip] = []
    _login_attempts[ip] = [t for t in _login_attempts[ip] if now - t < window]
    if len(_login_attempts[ip]) >= max_attempts: return False
    _login_attempts[ip].append(now)
    return True

# ============= HEALTH =============
@app.route('/api/health')
def health(): return jsonify(status='ok', db='connected', version='3.0')

@app.route('/api/status')
def status(): return jsonify(server='running', db='connected', version='3.0')

# ============= AUTH (Enhanced Security) =============
@app.route('/api/auth/login', methods=['POST'])
def login():
    d = request.json or {}
    ip = request.remote_addr or ''
    
    if not check_rate_limit(ip):
        return jsonify(error='Demasiados intentos. Espere unos minutos.'), 429
    
    if not d.get('username') or not d.get('password'):
        return jsonify(error='Usuario y contraseña requeridos'), 400
    
    user = db.fetchone('SELECT * FROM usuarios WHERE username=? AND activo=1', [d['username']])
    if not user: return jsonify(error='Credenciales invalidas'), 401
    
    # Check account lockout
    if user.get('bloqueado_hasta'):
        try:
            lock_until = datetime.strptime(user['bloqueado_hasta'], '%Y-%m-%d %H:%M:%S')
            if datetime.now() < lock_until:
                mins = int((lock_until - datetime.now()).total_seconds() / 60) + 1
                return jsonify(error=f'Cuenta bloqueada. Intente en {mins} minutos.'), 423
            else:
                db.execute("UPDATE usuarios SET intentos_fallidos=0, bloqueado_hasta=NULL WHERE id=?", [user['id']])
        except: pass
    
    if not check_password(d['password'], user['password_hash']):
        # Increment failed attempts
        intentos = (user.get('intentos_fallidos') or 0) + 1
        max_intentos = 5
        try:
            cfg = db.fetchone("SELECT valor FROM configuracion WHERE clave='max_intentos_login'")
            if cfg: max_intentos = int(cfg['valor'])
        except: pass
        
        if intentos >= max_intentos:
            bloqueo_mins = 15
            try:
                cfg = db.fetchone("SELECT valor FROM configuracion WHERE clave='bloqueo_minutos'")
                if cfg: bloqueo_mins = int(cfg['valor'])
            except: pass
            bloqueado_hasta = (datetime.now() + timedelta(minutes=bloqueo_mins)).strftime('%Y-%m-%d %H:%M:%S')
            db.execute("UPDATE usuarios SET intentos_fallidos=?, bloqueado_hasta=? WHERE id=?",
                [intentos, bloqueado_hasta, user['id']])
            log_activity(user['id'], 'login_bloqueado', f'Bloqueado por {bloqueo_mins} min tras {intentos} intentos')
            return jsonify(error=f'Cuenta bloqueada por {bloqueo_mins} minutos tras {max_intentos} intentos fallidos.'), 423
        
        db.execute("UPDATE usuarios SET intentos_fallidos=? WHERE id=?", [intentos, user['id']])
        restantes = max_intentos - intentos
        log_activity(user['id'], 'login_fallido', f'Intento {intentos}, quedan {restantes}')
        return jsonify(error=f'Credenciales invalidas. {restantes} intentos restantes.'), 401
    
    # Successful login - reset attempts
    db.execute("UPDATE usuarios SET ultimo_login=datetime('now','localtime'), intentos_fallidos=0, bloqueado_hasta=NULL WHERE id=?", [user['id']])
    token = make_token(user)
    log_activity(user['id'], 'login', f'Inicio de sesion desde {ip}')
    
    return jsonify(ok=True, token=token, user={
        'id': user['id'], 'username': user['username'],
        'nombre': user['nombre_completo'], 'rol': user['rol'], 'email': user['email']
    })

@app.route('/api/auth/me')
@auth_required
def auth_me():
    user = db.fetchone('SELECT id,username,nombre_completo,rol,email FROM usuarios WHERE id=?', [request.user['id']])
    if not user: return jsonify(error='Usuario no encontrado'), 404
    return jsonify(user)

@app.route('/api/auth/profile', methods=['GET', 'PUT'])
@auth_required
def auth_profile():
    if request.method == 'GET':
        user = db.fetchone('SELECT id,username,nombre_completo,rol,email FROM usuarios WHERE id=?', [request.user['id']])
        return jsonify(user) if user else (jsonify(error='No encontrado'), 404)
    d = request.json or {}
    updates = []; params = []
    if d.get('nombre_completo'):
        updates.append('nombre_completo=?'); params.append(d['nombre_completo'])
    if d.get('email'):
        updates.append('email=?'); params.append(d['email'])
    if d.get('password_nueva'):
        if len(d['password_nueva']) < 6:
            return jsonify(error='La contraseña debe tener al menos 6 caracteres'), 400
        user = db.fetchone('SELECT password_hash FROM usuarios WHERE id=?', [request.user['id']])
        if not user or not check_password(d.get('password_actual',''), user['password_hash']):
            return jsonify(error='Contraseña actual incorrecta'), 400
        updates.append('password_hash=?'); params.append(hash_password(d['password_nueva']))
        log_activity(request.user['id'], 'cambio_password', 'Password actualizado')
    if updates:
        params.append(request.user['id'])
        db.execute(f"UPDATE usuarios SET {','.join(updates)},updated_at=datetime('now','localtime') WHERE id=?", params)
    return jsonify(ok=True)

# ============= PRODUCTS =============
@app.route('/api/products')
@auth_required
def get_products():
    q = 'SELECT p.*, c.nombre AS categoria_nombre, c.color AS categoria_color, c.icono AS categoria_icono FROM productos p LEFT JOIN categorias c ON p.categoria_id=c.id WHERE 1=1'
    params = []
    if request.args.get('active') is not None:
        q += ' AND p.activo=?'; params.append(1 if request.args['active']=='true' else 0)
    else: q += ' AND p.activo=1'
    if request.args.get('search'):
        s = f"%{request.args['search']}%"; q += ' AND (p.nombre LIKE ? OR p.codigo_barra LIKE ?)'; params += [s,s]
    if request.args.get('category'): q += ' AND p.categoria_id=?'; params.append(request.args['category'])
    if request.args.get('low_stock')=='true': q += ' AND p.stock<=p.stock_minimo'
    q += ' ORDER BY p.nombre ASC'
    rows = db.fetchall(q, params)
    for r in rows: r['precio']=rnd(r['precio']); r['costo']=rnd(r['costo']); r['stock']=rnd(r['stock']); r['stock_minimo']=rnd(r['stock_minimo'])
    return jsonify(rows)

@app.route('/api/products', methods=['POST'])
@auth_required
@require_role('admin','supervisor')
def create_product():
    d = request.json or {}
    if not d.get('nombre','').strip(): return jsonify(error='Nombre requerido'), 400
    try:
        c = db.execute("INSERT INTO productos (codigo_barra,nombre,descripcion,precio,costo,stock,stock_minimo,unidad,categoria_id) VALUES (?,?,?,?,?,?,?,?,?)",
            [d.get('codigo_barra') or None, d['nombre'].strip(), d.get('descripcion'), rnd(d.get('precio',0)), rnd(d.get('costo',0)),
             rnd(d.get('stock',0)), rnd(d.get('stock_minimo',5)), d.get('unidad','unidad'), fk(d.get('categoria_id'))])
        prod = db.fetchone('SELECT * FROM productos WHERE id=?', [c.lastrowid])
        log_activity(request.user['id'], 'crear_producto', f"Producto: {d['nombre'].strip()}")
        return jsonify(prod), 201
    except Exception as e:
        if 'UNIQUE' in str(e): return jsonify(error='Codigo de barras duplicado'), 409
        return jsonify(error=str(e)), 500

@app.route('/api/products/<int:pid>')
@auth_required
def get_product(pid):
    r = db.fetchone('SELECT p.*,c.nombre AS categoria_nombre FROM productos p LEFT JOIN categorias c ON p.categoria_id=c.id WHERE p.id=?', [pid])
    if not r: return jsonify(error='No encontrado'), 404
    r['precio']=rnd(r['precio']); r['costo']=rnd(r['costo']); r['stock']=rnd(r['stock']); r['stock_minimo']=rnd(r['stock_minimo'])
    return jsonify(r)

@app.route('/api/products/<int:pid>', methods=['PUT'])
@auth_required
@require_role('admin','supervisor')
def update_product(pid):
    d = request.json or {}
    if not d.get('nombre','').strip(): return jsonify(error='Nombre requerido'), 400
    cur = db.fetchone('SELECT * FROM productos WHERE id=?', [pid])
    if not cur: return jsonify(error='No encontrado'), 404
    stock_ant = rnd(cur['stock'])
    stock_new = rnd(d['stock']) if 'stock' in d and d['stock'] is not None and d['stock'] != '' else stock_ant
    precio_ant = rnd(cur['precio']); costo_ant = rnd(cur['costo'])
    precio_new = rnd(d.get('precio',0)); costo_new = rnd(d.get('costo',0))
    try:
        db.execute("""UPDATE productos SET codigo_barra=?,nombre=?,descripcion=?,precio=?,costo=?,stock=?,
            stock_minimo=?,unidad=?,categoria_id=?,activo=?,updated_at=datetime('now','localtime') WHERE id=?""",
            [d.get('codigo_barra') or None, d['nombre'].strip(), d.get('descripcion'), precio_new,
             costo_new, stock_new, rnd(d.get('stock_minimo',5)), d.get('unidad','unidad'),
             fk(d.get('categoria_id')), 1 if d.get('activo',1) else 0, pid])
        if stock_new != stock_ant:
            dif = abs(stock_new - stock_ant); tipo = 'entrada' if stock_new > stock_ant else 'salida'
            db.execute("INSERT INTO movimientos_inventario (producto_id,tipo,cantidad,stock_anterior,stock_nuevo,referencia,usuario_id,nota) VALUES (?,?,?,?,?,'Edicion de producto',?,'Ajuste por edicion')",
                [pid, tipo, dif, stock_ant, stock_new, request.user['id']])
        if precio_ant != precio_new or costo_ant != costo_new:
            db.execute("INSERT INTO historial_precios (producto_id,precio_anterior,precio_nuevo,costo_anterior,costo_nuevo,usuario_id,motivo) VALUES (?,?,?,?,?,?,?)",
                [pid, precio_ant, precio_new, costo_ant, costo_new, request.user['id'], d.get('motivo_precio','Actualizacion de producto')])
        check_stock_alerts()
        return jsonify(ok=True)
    except Exception as e:
        if 'UNIQUE' in str(e): return jsonify(error='Codigo duplicado'), 409
        return jsonify(error=str(e)), 500

@app.route('/api/products/<int:pid>/stock', methods=['PUT'])
@auth_required
@require_role('admin','supervisor')
def update_stock(pid):
    d = request.json or {}
    cantidad = float(d.get('cantidad',0))
    if cantidad <= 0: return jsonify(error='Cantidad invalida'), 400
    prod = db.fetchone('SELECT stock FROM productos WHERE id=?', [pid])
    if not prod: return jsonify(error='No encontrado'), 404
    stock_ant = float(prod['stock']); tipo = d.get('tipo','entrada')
    if tipo == 'entrada': stock_new = stock_ant + cantidad
    elif tipo == 'salida':
        stock_new = stock_ant - cantidad
        if stock_new < 0: return jsonify(error='Stock insuficiente'), 400
    elif tipo == 'ajuste': stock_new = cantidad
    else: return jsonify(error='Tipo invalido'), 400
    db.execute('UPDATE productos SET stock=? WHERE id=?', [stock_new, pid])
    db.execute('INSERT INTO movimientos_inventario (producto_id,tipo,cantidad,stock_anterior,stock_nuevo,usuario_id,nota) VALUES (?,?,?,?,?,?,?)',
        [pid, tipo, cantidad, stock_ant, stock_new, request.user['id'], d.get('nota')])
    check_stock_alerts()
    return jsonify(ok=True, stock_nuevo=stock_new)

@app.route('/api/products/<int:pid>', methods=['DELETE'])
@auth_required
@require_role('admin')
def delete_product(pid):
    db.execute('UPDATE productos SET activo=0 WHERE id=?', [pid]); return jsonify(ok=True)

@app.route('/api/products/barcode/<code>')
@auth_required
def get_by_barcode(code):
    r = db.fetchone('SELECT p.*,c.nombre AS categoria_nombre,c.color AS categoria_color FROM productos p LEFT JOIN categorias c ON p.categoria_id=c.id WHERE p.codigo_barra=? AND p.activo=1', [code])
    if not r: return jsonify(error='No encontrado'), 404
    r['precio']=rnd(r['precio']); r['costo']=rnd(r['costo']); r['stock']=rnd(r['stock'])
    return jsonify(r)

# ============= PRICE HISTORY =============
@app.route('/api/products/<int:pid>/price-history')
@auth_required
def get_price_history(pid):
    rows = db.fetchall("""SELECT h.*, u.nombre_completo AS usuario_nombre FROM historial_precios h
        LEFT JOIN usuarios u ON h.usuario_id=u.id WHERE h.producto_id=? ORDER BY h.created_at DESC LIMIT 50""", [pid])
    return jsonify(rows)

@app.route('/api/price-history')
@auth_required
def get_all_price_history():
    fr = request.args.get('from', (datetime.now()-timedelta(days=30)).strftime('%Y-%m-%d'))
    to = request.args.get('to', datetime.now().strftime('%Y-%m-%d'))
    rows = db.fetchall("""SELECT h.*, p.nombre AS producto_nombre, p.codigo_barra, u.nombre_completo AS usuario_nombre
        FROM historial_precios h JOIN productos p ON h.producto_id=p.id
        LEFT JOIN usuarios u ON h.usuario_id=u.id
        WHERE h.created_at>=? AND h.created_at<=? ORDER BY h.created_at DESC LIMIT 200""", [fr, to+' 23:59:59'])
    return jsonify(rows)

# ============= STOCK ALERTS =============
@app.route('/api/alerts')
@auth_required
def get_alerts():
    return jsonify(db.fetchall("""SELECT a.*,p.nombre AS producto_nombre,p.stock,p.stock_minimo
        FROM alertas_stock a JOIN productos p ON a.producto_id=p.id
        WHERE a.leida=0 ORDER BY a.created_at DESC LIMIT 50"""))

@app.route('/api/alerts/count')
@auth_required
def alerts_count():
    r = db.fetchone("SELECT COUNT(*) AS c FROM alertas_stock WHERE leida=0")
    low = db.fetchone("SELECT COUNT(*) AS c FROM productos WHERE activo=1 AND stock<=stock_minimo")
    return jsonify(alertas=r['c'], stock_bajo=low['c'])

@app.route('/api/alerts/<int:aid>/read', methods=['PUT'])
@auth_required
def mark_alert_read(aid):
    db.execute('UPDATE alertas_stock SET leida=1 WHERE id=?', [aid]); return jsonify(ok=True)

@app.route('/api/alerts/read-all', methods=['PUT'])
@auth_required
def mark_all_read():
    db.execute('UPDATE alertas_stock SET leida=1 WHERE leida=0'); return jsonify(ok=True)

@app.route('/api/alerts/refresh', methods=['POST'])
@auth_required
def refresh_alerts():
    check_stock_alerts(); return jsonify(ok=True)

# Categories
@app.route('/api/products/categories/all')
@auth_required
def get_categories():
    return jsonify(db.fetchall('SELECT * FROM categorias WHERE activo=1 ORDER BY nombre'))

@app.route('/api/products/categories', methods=['POST'])
@auth_required
@require_role('admin')
def create_category():
    d = request.json or {}
    c = db.execute('INSERT INTO categorias (nombre,color,icono) VALUES (?,?,?)', [d['nombre'],d.get('color','#2563eb'),d.get('icono','TAG')])
    return jsonify(db.fetchone('SELECT * FROM categorias WHERE id=?', [c.lastrowid])), 201

@app.route('/api/products/categories/<int:cid>', methods=['PUT'])
@auth_required
@require_role('admin')
def update_category(cid):
    d = request.json or {}
    db.execute('UPDATE categorias SET nombre=?,color=?,icono=? WHERE id=?', [d['nombre'],d.get('color'),d.get('icono'),cid])
    return jsonify(ok=True)

@app.route('/api/products/categories/<int:cid>', methods=['DELETE'])
@auth_required
@require_role('admin')
def delete_category(cid):
    db.execute('UPDATE categorias SET activo=0 WHERE id=?', [cid]); return jsonify(ok=True)

# Inventory
@app.route('/api/products/inventory/adjustment', methods=['POST'])
@auth_required
@require_role('admin','supervisor')
def bulk_adjust():
    d = request.json or {}; results = []
    for adj in d.get('adjustments', []):
        prod = db.fetchone('SELECT id,nombre,stock FROM productos WHERE id=? AND activo=1', [adj['producto_id']])
        if not prod: continue
        stock_ant = float(prod['stock']); stock_new = float(adj['stock_fisico'])
        if stock_ant == stock_new: continue
        dif = stock_new - stock_ant
        db.execute('UPDATE productos SET stock=? WHERE id=?', [stock_new, adj['producto_id']])
        db.execute("INSERT INTO movimientos_inventario (producto_id,tipo,cantidad,stock_anterior,stock_nuevo,referencia,usuario_id,nota) VALUES (?,'ajuste',?,?,?,'Ajuste inventario fisico',?,?)",
            [adj['producto_id'], abs(dif), stock_ant, stock_new, request.user['id'], adj.get('nota','Ajuste inventario fisico')])
        results.append({'producto_id':adj['producto_id'],'nombre':prod['nombre'],'stock_anterior':stock_ant,'stock_nuevo':stock_new,'diferencia':dif})
    check_stock_alerts()
    return jsonify(results)

@app.route('/api/products/inventory/movements')
@auth_required
def get_movements():
    q = """SELECT m.*,p.nombre AS producto_nombre,u.nombre_completo AS usuario_nombre
           FROM movimientos_inventario m JOIN productos p ON m.producto_id=p.id
           LEFT JOIN usuarios u ON m.usuario_id=u.id"""
    params = []
    if request.args.get('producto_id'): q += ' WHERE m.producto_id=?'; params.append(request.args['producto_id'])
    q += ' ORDER BY m.created_at DESC LIMIT 200'
    return jsonify(db.fetchall(q, params))

# Excel export/import
@app.route('/api/products/export/excel')
@auth_required
def export_excel():
    import openpyxl
    wb = openpyxl.Workbook(); ws = wb.active; ws.title = 'Productos'
    headers = ['Codigo Barra','Nombre','Descripcion','Precio','Costo','Stock','Stock Minimo','Unidad','Categoria']
    ws.append(headers)
    rows = db.fetchall('SELECT p.*,c.nombre AS cat FROM productos p LEFT JOIN categorias c ON p.categoria_id=c.id WHERE p.activo=1 ORDER BY p.nombre')
    for r in rows:
        ws.append([r['codigo_barra'],r['nombre'],r['descripcion'],float(r['precio']),float(r['costo']),float(r['stock']),float(r['stock_minimo']),r['unidad'],r.get('cat','')])
    buf = io.BytesIO(); wb.save(buf); buf.seek(0)
    return send_file(buf, mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', as_attachment=True, download_name='productos.xlsx')

@app.route('/api/products/export/template')
@app.route('/api/products/template/excel')
@auth_required
def export_template():
    import openpyxl
    wb = openpyxl.Workbook(); ws = wb.active; ws.title = 'Productos'
    ws.append(['Codigo Barra','Nombre','Descripcion','Precio','Costo','Stock','Stock Minimo','Unidad','Categoria'])
    ws.append(['7701000112345','Ejemplo Producto','Descripcion',5000,3000,20,5,'unidad','Bebidas'])
    buf = io.BytesIO(); wb.save(buf); buf.seek(0)
    return send_file(buf, mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', as_attachment=True, download_name='plantilla_productos.xlsx')

@app.route('/api/products/import/excel', methods=['POST'])
@auth_required
@require_role('admin')
def import_excel():
    import openpyxl
    f = request.files.get('file')
    if not f: return jsonify(error='Archivo requerido'), 400
    wb = openpyxl.load_workbook(io.BytesIO(f.read())); ws = wb.active
    rows = list(ws.iter_rows(min_row=2, values_only=True))
    created = updated = errors = 0
    cats = {c['nombre'].lower():c['id'] for c in db.fetchall('SELECT id,nombre FROM categorias WHERE activo=1')}
    for row in rows:
        if not row or len(row) < 2 or not row[1]: continue
        try:
            cb = str(row[0]).strip() if row[0] else None; nombre = str(row[1]).strip()
            desc = str(row[2]).strip() if len(row)>2 and row[2] else None
            precio = float(row[3] or 0) if len(row)>3 else 0; costo = float(row[4] or 0) if len(row)>4 else 0
            stock = float(row[5] or 0) if len(row)>5 else 0; stock_min = float(row[6] or 5) if len(row)>6 else 5
            unidad = str(row[7]).strip() if len(row)>7 and row[7] else 'unidad'
            cat_name = str(row[8]).strip().lower() if len(row)>8 and row[8] else None
            cat_id = cats.get(cat_name) if cat_name else None
            existing = db.fetchone('SELECT id FROM productos WHERE codigo_barra=? AND codigo_barra IS NOT NULL', [cb]) if cb else None
            if existing:
                db.execute('UPDATE productos SET nombre=?,descripcion=?,precio=?,costo=?,stock=?,stock_minimo=?,unidad=?,categoria_id=?,activo=1 WHERE id=?',
                    [nombre,desc,precio,costo,stock,stock_min,unidad,cat_id,existing['id']]); updated += 1
            else:
                db.execute('INSERT INTO productos (codigo_barra,nombre,descripcion,precio,costo,stock,stock_minimo,unidad,categoria_id) VALUES (?,?,?,?,?,?,?,?,?)',
                    [cb,nombre,desc,precio,costo,stock,stock_min,unidad,cat_id]); created += 1
        except: errors += 1
    log_activity(request.user['id'], 'importar_excel', f'{created} creados, {updated} actualizados')
    return jsonify(ok=True, created=created, updated=updated, errors=errors, total=len(rows))

# ============= SALES (Enhanced with user session tracking) =============
@app.route('/api/sales', methods=['POST'])
@auth_required
def create_sale():
    d = request.json or {}
    items = d.get('items', [])
    if not items: return jsonify(error='Items requeridos'), 400
    
    for item in items:
        pid = fk(item.get('producto_id'))
        if not pid: return jsonify(error='producto_id invalido en items'), 400
        item['producto_id'] = pid
    
    # Get current open cash register for this user
    caja = db.fetchone("SELECT id FROM aperturas_caja WHERE usuario_id=? AND estado='abierta'", [request.user['id']])
    apertura_caja_id = caja['id'] if caja else None
    
    folio = gen_folio('VTA')
    subtotal = 0
    for i in items:
        item_sub = float(i['precio_unitario'])*float(i['cantidad'])
        desc_tipo = i.get('descuento_tipo','ninguno')
        desc_valor = float(i.get('descuento_valor',0))
        if desc_tipo == 'porcentaje': i['_desc_monto'] = item_sub * desc_valor / 100
        elif desc_tipo == 'fijo': i['_desc_monto'] = min(desc_valor, item_sub)
        else: i['_desc_monto'] = 0
        subtotal += (item_sub - i['_desc_monto'])

    descuento_global = float(d.get('descuento', 0))
    desc_global_tipo = d.get('descuento_tipo', 'fijo')
    if desc_global_tipo == 'porcentaje':
        descuento_monto = subtotal * descuento_global / 100
    else:
        descuento_monto = min(descuento_global, subtotal)

    tax_cfg = db.fetchone("SELECT valor FROM configuracion WHERE clave='impuesto'")
    tax_rate = float(tax_cfg['valor'])/100 if tax_cfg and tax_cfg['valor'] else 0
    impuesto = (subtotal - descuento_monto) * tax_rate
    total = subtotal - descuento_monto + impuesto
    es_credito = 1 if d.get('es_credito') else 0

    c = db.execute("""INSERT INTO ventas (folio,usuario_id,cliente_id,subtotal,descuento,impuesto,total,
        metodo_pago,monto_recibido,cambio,nota,es_credito,apertura_caja_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        [folio, request.user['id'], fk(d.get('cliente_id')), round(subtotal), round(descuento_monto), round(impuesto), round(total),
         d.get('metodo_pago','efectivo'), round(float(d.get('monto_recibido',0))), round(float(d.get('cambio',0))), d.get('nota'), es_credito, apertura_caja_id])
    venta_id = c.lastrowid

    for item in items:
        item_sub = float(item['precio_unitario']) * float(item['cantidad'])
        desc_monto = item.get('_desc_monto', 0)
        db.execute('INSERT INTO detalles_venta (venta_id,producto_id,cantidad,precio_unitario,subtotal,descuento_tipo,descuento_valor,descuento_monto) VALUES (?,?,?,?,?,?,?,?)',
            [venta_id, item['producto_id'], item['cantidad'], item['precio_unitario'], round(item_sub - desc_monto),
             item.get('descuento_tipo','ninguno'), float(item.get('descuento_valor',0)), round(desc_monto)])
        prod = db.fetchone('SELECT stock FROM productos WHERE id=?', [item['producto_id']])
        if prod:
            stock_ant = float(prod['stock']); stock_new = stock_ant - float(item['cantidad'])
            db.execute('UPDATE productos SET stock=? WHERE id=?', [stock_new, item['producto_id']])
            db.execute("INSERT INTO movimientos_inventario (producto_id,tipo,cantidad,stock_anterior,stock_nuevo,referencia,usuario_id) VALUES (?,'venta',?,?,?,?,?)",
                [item['producto_id'], item['cantidad'], stock_ant, stock_new, f'Venta {folio}', request.user['id']])

    if es_credito and fk(d.get('cliente_id')):
        dias = int(db.fetchone("SELECT valor FROM configuracion WHERE clave='dias_credito_default'")['valor'] or 30)
        vencimiento = (datetime.now() + timedelta(days=dias)).strftime('%Y-%m-%d')
        db.execute("INSERT INTO cuentas_por_cobrar (cliente_id,venta_id,monto_total,saldo,fecha_vencimiento,nota) VALUES (?,?,?,?,?,?)",
            [fk(d['cliente_id']), venta_id, round(total), round(total), vencimiento, f'Venta a credito {folio}'])

    check_stock_alerts()
    log_activity(request.user['id'], 'venta', f'{folio} - Total: ${round(total):,}')
    return jsonify(ok=True, venta_id=venta_id, folio=folio, total=round(total)), 201

@app.route('/api/sales')
@auth_required
def get_sales():
    q = """SELECT v.*,u.nombre_completo AS usuario_nombre,c.nombre AS cliente_nombre,
           (SELECT COUNT(*) FROM detalles_venta WHERE venta_id=v.id) AS num_productos,
           (SELECT COALESCE(SUM(descuento_monto),0) FROM detalles_venta WHERE venta_id=v.id) AS descuento_items
           FROM ventas v JOIN usuarios u ON v.usuario_id=u.id LEFT JOIN clientes c ON v.cliente_id=c.id WHERE 1=1"""
    params = []
    # Cajeros only see their own sales
    if request.user.get('rol') == 'cajero':
        q += ' AND v.usuario_id=?'; params.append(request.user['id'])
    if request.args.get('usuario_id') and request.user.get('rol') in ('admin','supervisor'):
        q += ' AND v.usuario_id=?'; params.append(request.args['usuario_id'])
    if request.args.get('from'): q+=' AND v.created_at>=?'; params.append(request.args['from'])
    if request.args.get('to'): q+=' AND v.created_at<=?'; params.append(request.args['to']+' 23:59:59')
    if request.args.get('estado'): q+=' AND v.estado=?'; params.append(request.args['estado'])
    q += ' ORDER BY v.created_at DESC LIMIT 100'
    return jsonify(ventas=db.fetchall(q, params), total=0)

@app.route('/api/sales/<int:sid>')
@auth_required
def get_sale(sid):
    v = db.fetchone("""SELECT v.*,u.nombre_completo AS usuario_nombre,c.nombre AS cliente_nombre
        FROM ventas v JOIN usuarios u ON v.usuario_id=u.id LEFT JOIN clientes c ON v.cliente_id=c.id WHERE v.id=?""", [sid])
    if not v: return jsonify(error='No encontrada'), 404
    items = db.fetchall("""SELECT dv.*,p.nombre AS producto_nombre,p.codigo_barra
        FROM detalles_venta dv JOIN productos p ON dv.producto_id=p.id WHERE dv.venta_id=?""", [sid])
    cfg = db.fetchall('SELECT clave,valor FROM configuracion')
    config = {c['clave']:c['valor'] for c in cfg}
    v['items'] = items
    return jsonify(venta=v, config=config)

@app.route('/api/sales/<int:sid>/cancel', methods=['PUT'])
@auth_required
def cancel_sale(sid):
    v = db.fetchone('SELECT * FROM ventas WHERE id=? AND estado="completada"', [sid])
    if not v: return jsonify(error='Venta no encontrada o ya cancelada'), 404
    # Only admin/supervisor or the sale owner can cancel
    if request.user.get('rol') == 'cajero' and v['usuario_id'] != request.user['id']:
        return jsonify(error='No tiene permisos para cancelar esta venta'), 403
    items = db.fetchall('SELECT * FROM detalles_venta WHERE venta_id=?', [sid])
    for item in items:
        prod = db.fetchone('SELECT stock FROM productos WHERE id=?', [item['producto_id']])
        if prod:
            stock_ant = float(prod['stock']); stock_new = stock_ant + float(item['cantidad'])
            db.execute('UPDATE productos SET stock=? WHERE id=?', [stock_new, item['producto_id']])
            db.execute("INSERT INTO movimientos_inventario (producto_id,tipo,cantidad,stock_anterior,stock_nuevo,referencia,usuario_id) VALUES (?,'entrada',?,?,?,?,?)",
                [item['producto_id'], item['cantidad'], stock_ant, stock_new, f'Cancelacion {v["folio"]}', request.user['id']])
    db.execute("UPDATE ventas SET estado='cancelada' WHERE id=?", [sid])
    db.execute("UPDATE cuentas_por_cobrar SET estado='pagada' WHERE venta_id=?", [sid])
    check_stock_alerts()
    log_activity(request.user['id'], 'cancelar_venta', f'Folio: {v["folio"]}')
    return jsonify(ok=True)

# ============= THERMAL TICKET =============
@app.route('/api/sales/<int:sid>/ticket')
@auth_required
def get_ticket(sid):
    v = db.fetchone("""SELECT v.*,u.nombre_completo AS usuario_nombre,c.nombre AS cliente_nombre
        FROM ventas v JOIN usuarios u ON v.usuario_id=u.id LEFT JOIN clientes c ON v.cliente_id=c.id WHERE v.id=?""", [sid])
    if not v: return jsonify(error='No encontrada'), 404
    items = db.fetchall("""SELECT dv.*,p.nombre AS producto_nombre FROM detalles_venta dv
        JOIN productos p ON dv.producto_id=p.id WHERE dv.venta_id=?""", [sid])
    cfg = {c['clave']:c['valor'] for c in db.fetchall('SELECT clave,valor FROM configuracion')}
    W = 48
    sep = '-' * W
    lines = []
    lines.append(cfg.get('nombre_negocio','POS PRO').center(W))
    lines.append(cfg.get('direccion','').center(W))
    lines.append(f"Tel: {cfg.get('telefono','')}".center(W))
    lines.append(f"NIT: {cfg.get('rfc','')}".center(W))
    lines.append(sep)
    lines.append(f"Folio: {v['folio']}")
    lines.append(f"Fecha: {v['created_at']}")
    lines.append(f"Cajero: {v['usuario_nombre']}")
    if v.get('cliente_nombre'): lines.append(f"Cliente: {v['cliente_nombre']}")
    lines.append(sep)
    lines.append(f"{'PRODUCTO':<24}{'CANT':>4}{'PREC':>10}{'TOTAL':>10}")
    lines.append(sep)
    subtotal_bruto = 0
    total_desc_items = 0
    for i in items:
        nombre = i['producto_nombre'][:24]
        cant = int(i['cantidad']); prec = int(i['precio_unitario'])
        bruto = cant * prec  # Raw subtotal before discount
        subtotal_bruto += bruto
        desc_item = int(float(i.get('descuento_monto',0) or 0))
        total_desc_items += desc_item
        lines.append(f"{nombre:<24}{cant:>4}{prec:>10,}{bruto:>10,}")
        if desc_item > 0:
            lines.append(f"  Desc: -{desc_item:,}")
    desc_global = int(float(v.get('descuento',0) or 0))
    total_descuento = total_desc_items + desc_global
    lines.append(sep)
    lines.append(f"{'SUBTOTAL:':<24}{'':>4}{'':>10}{subtotal_bruto:>10,}")
    if total_descuento > 0:
        lines.append(f"{'DESCUENTO:':<24}{'':>4}{'':>10}{-total_descuento:>10,}")
    if v.get('impuesto') and float(v['impuesto']) > 0:
        lines.append(f"{'IVA:':<24}{'':>4}{'':>10}{int(v['impuesto']):>10,}")
    lines.append(sep)
    lines.append(f"{'*** TOTAL ***':<24}{'':>4}{'':>10}{int(v['total']):>10,}")
    lines.append(sep)
    pago_label = {'efectivo':'Efectivo','tarjeta':'Tarjeta','transferencia':'Transfer.'}.get(v['metodo_pago'],v['metodo_pago'])
    lines.append(f"Pago: {pago_label}")
    if v['metodo_pago'] == 'efectivo':
        lines.append(f"Recibido: ${int(v['monto_recibido']):,}")
        lines.append(f"Cambio:   ${int(v['cambio']):,}")
    if v.get('es_credito'): lines.append("*** VENTA A CREDITO ***".center(W))
    lines.append(sep)
    lines.append(cfg.get('ticket_footer','Gracias por su compra!').center(W))
    lines.append(cfg.get('ticket_footer_2','').center(W))
    lines.append('')
    return jsonify(ticket='\n'.join(lines), config=cfg)

# ============= PDF INVOICE GENERATOR =============
@app.route('/api/sales/<int:sid>/pdf')
@auth_required
def generate_pdf(sid):
    v = db.fetchone("""SELECT v.*,u.nombre_completo AS usuario_nombre,c.nombre AS cliente_nombre
        FROM ventas v JOIN usuarios u ON v.usuario_id=u.id LEFT JOIN clientes c ON v.cliente_id=c.id WHERE v.id=?""", [sid])
    if not v: return jsonify(error='No encontrada'), 404
    items = db.fetchall("""SELECT dv.*,p.nombre AS producto_nombre FROM detalles_venta dv
        JOIN productos p ON dv.producto_id=p.id WHERE dv.venta_id=?""", [sid])
    cfg = {c['clave']:c['valor'] for c in db.fetchall('SELECT clave,valor FROM configuracion')}
    
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.pdfgen import canvas as pdf_canvas
        from reportlab.lib import colors
        
        buf = io.BytesIO()
        c = pdf_canvas.Canvas(buf, pagesize=letter)
        W, H = letter
        
        # Header
        c.setFillColor(colors.HexColor('#1e40af'))
        c.rect(0, H-100, W, 100, fill=True, stroke=False)
        c.setFillColor(colors.white)
        c.setFont('Helvetica-Bold', 20)
        c.drawString(40, H-45, cfg.get('nombre_negocio','POS PRO'))
        c.setFont('Helvetica', 10)
        c.drawString(40, H-62, cfg.get('direccion',''))
        c.drawString(40, H-76, f"Tel: {cfg.get('telefono','')} | NIT: {cfg.get('rfc','')}")
        c.setFont('Helvetica-Bold', 14)
        c.drawRightString(W-40, H-45, 'FACTURA')
        c.setFont('Helvetica-Bold', 12)
        c.drawRightString(W-40, H-62, v['folio'])
        c.setFont('Helvetica', 10)
        c.drawRightString(W-40, H-76, (v.get('created_at',''))[:19])
        
        y = H - 130
        c.setFillColor(colors.HexColor('#f1f5f9'))
        c.rect(30, y-55, W-60, 50, fill=True, stroke=False)
        c.setFillColor(colors.HexColor('#1e293b'))
        c.setFont('Helvetica-Bold', 10)
        c.drawString(40, y-18, 'CLIENTE:')
        c.setFont('Helvetica', 10)
        c.drawString(110, y-18, v.get('cliente_nombre','CONSUMIDOR FINAL'))
        c.setFont('Helvetica-Bold', 10)
        c.drawString(300, y-18, 'Cajero:')
        c.setFont('Helvetica', 10)
        c.drawString(350, y-18, v.get('usuario_nombre',''))
        
        y -= 70
        c.setFillColor(colors.HexColor('#1e40af'))
        c.rect(30, y-20, W-60, 20, fill=True, stroke=False)
        c.setFillColor(colors.white)
        c.setFont('Helvetica-Bold', 9)
        c.drawString(40, y-14, 'PRODUCTO')
        c.drawRightString(330, y-14, 'CANT.')
        c.drawRightString(390, y-14, 'P.UNIT.')
        c.drawRightString(W-40, y-14, 'SUBTOTAL')
        y -= 28
        
        sub_bruto = 0
        for idx, it in enumerate(items):
            if y < 100: c.showPage(); y = H - 40
            if idx % 2 == 0:
                c.setFillColor(colors.HexColor('#f8fafc'))
                c.rect(30, y-16, W-60, 20, fill=True, stroke=False)
            c.setFillColor(colors.HexColor('#1e293b'))
            c.setFont('Helvetica', 9)
            cant = int(it['cantidad']); precio = int(it['precio_unitario'])
            bruto = cant * precio; sub_bruto += bruto
            c.drawString(40, y-12, (it['producto_nombre'] or '')[:35])
            c.drawRightString(330, y-12, str(cant))
            c.drawRightString(390, y-12, f"${precio:,}")
            c.drawRightString(W-40, y-12, f"${bruto:,}")
            y -= 20
        
        y -= 5
        c.setStrokeColor(colors.HexColor('#e2e8f0')); c.line(30, y, W-30, y); y -= 20
        c.setFont('Helvetica', 11)
        c.drawRightString(W-120, y, 'Subtotal:'); c.drawRightString(W-40, y, f"${sub_bruto:,}"); y -= 18
        desc = int(float(v.get('descuento',0) or 0))
        if desc > 0:
            c.setFillColor(colors.HexColor('#dc2626'))
            c.drawRightString(W-120, y, 'Descuento:'); c.drawRightString(W-40, y, f"-${desc:,}"); y -= 18
        c.setFillColor(colors.HexColor('#1e293b'))
        y += 2
        c.setFillColor(colors.HexColor('#1e40af')); c.rect(W-250, y-25, 220, 30, fill=True, stroke=False)
        c.setFillColor(colors.white); c.setFont('Helvetica-Bold', 14)
        c.drawRightString(W-120, y-16, 'TOTAL:'); c.drawRightString(W-45, y-16, f"${int(v['total']):,}")
        
        c.setFillColor(colors.HexColor('#94a3b8')); c.setFont('Helvetica', 9)
        c.drawCentredString(W/2, 40, cfg.get('ticket_footer','Gracias por su compra!'))
        c.drawCentredString(W/2, 28, f"POS PRO v3.0 | {v['folio']}")
        c.save()
        buf.seek(0)
        return send_file(buf, as_attachment=True, download_name=f"Factura_{v['folio']}.pdf", mimetype='application/pdf')
    except ImportError:
        return jsonify(error='reportlab no instalado. Use PDF desde el frontend (jsPDF).'), 501

# ============= SERVER INFO (for mobile app) =============
@app.route('/api/server-info')
def server_info():
    return jsonify(server='POS PRO', version='3.0', mobile=True)

# ============= CLIENTS =============
@app.route('/api/clients')
@auth_required
def get_clients():
    return jsonify(db.fetchall('SELECT * FROM clientes WHERE activo=1 ORDER BY nombre'))

@app.route('/api/clients/search')
@auth_required
def search_clients():
    s = f"%{request.args.get('q','')}%"
    return jsonify(db.fetchall('SELECT * FROM clientes WHERE activo=1 AND (nombre LIKE ? OR telefono LIKE ? OR email LIKE ?) ORDER BY nombre LIMIT 20', [s,s,s]))

@app.route('/api/clients/default')
@auth_required
def default_client():
    r = db.fetchone("SELECT id,nombre,telefono,email,rfc FROM clientes WHERE nombre='CONSUMIDOR FINAL' AND activo=1")
    if not r:
        db.execute("INSERT INTO clientes (nombre) VALUES ('CONSUMIDOR FINAL')")
        r = db.fetchone("SELECT id,nombre,telefono,email,rfc FROM clientes WHERE nombre='CONSUMIDOR FINAL'")
    return jsonify(r)

@app.route('/api/clients', methods=['POST'])
@auth_required
def create_client():
    d = request.json or {}
    if not d.get('nombre'): return jsonify(error='Nombre requerido'), 400
    c = db.execute('INSERT INTO clientes (nombre,telefono,email,rfc,direccion,notas,limite_credito) VALUES (?,?,?,?,?,?,?)',
        [d['nombre'],d.get('telefono'),d.get('email'),d.get('rfc'),d.get('direccion'),d.get('notas'),float(d.get('limite_credito',0))])
    return jsonify(db.fetchone('SELECT * FROM clientes WHERE id=?', [c.lastrowid])), 201

@app.route('/api/clients/<int:cid>')
@auth_required
def get_client(cid):
    r = db.fetchone('SELECT * FROM clientes WHERE id=?', [cid])
    return jsonify(r) if r else (jsonify(error='No encontrado'), 404)

@app.route('/api/clients/<int:cid>', methods=['PUT'])
@auth_required
def update_client(cid):
    d = request.json or {}
    db.execute('UPDATE clientes SET nombre=?,telefono=?,email=?,rfc=?,direccion=?,notas=?,limite_credito=? WHERE id=?',
        [d.get('nombre'),d.get('telefono'),d.get('email'),d.get('rfc'),d.get('direccion'),d.get('notas'),float(d.get('limite_credito',0)),cid])
    return jsonify(ok=True)

@app.route('/api/clients/<int:cid>', methods=['DELETE'])
@auth_required
def delete_client(cid):
    db.execute('UPDATE clientes SET activo=0 WHERE id=?', [cid]); return jsonify(ok=True)

@app.route('/api/clients/<int:cid>/purchases')
@auth_required
def client_purchases(cid):
    return jsonify(db.fetchall('SELECT * FROM ventas WHERE cliente_id=? ORDER BY created_at DESC LIMIT 50', [cid]))

# ============= CREDITS =============
@app.route('/api/credits')
@auth_required
def get_credits():
    estado = request.args.get('estado')
    q = """SELECT cc.*,c.nombre AS cliente_nombre,c.telefono AS cliente_telefono,v.folio AS venta_folio
        FROM cuentas_por_cobrar cc JOIN clientes c ON cc.cliente_id=c.id
        LEFT JOIN ventas v ON cc.venta_id=v.id WHERE 1=1"""
    params = []
    if estado: q += ' AND cc.estado=?'; params.append(estado)
    q += ' ORDER BY cc.created_at DESC LIMIT 100'
    return jsonify(db.fetchall(q, params))

@app.route('/api/credits/summary')
@auth_required
def credits_summary():
    total = db.fetchone("SELECT COALESCE(SUM(saldo),0) AS total_deuda, COUNT(*) AS num_cuentas FROM cuentas_por_cobrar WHERE estado IN ('pendiente','parcial')")
    vencidas = db.fetchone("SELECT COALESCE(SUM(saldo),0) AS total, COUNT(*) AS c FROM cuentas_por_cobrar WHERE estado IN ('pendiente','parcial') AND fecha_vencimiento<date('now')")
    return jsonify(total_deuda=total['total_deuda'], num_cuentas=total['num_cuentas'],
                   deuda_vencida=vencidas['total'], cuentas_vencidas=vencidas['c'])

@app.route('/api/credits', methods=['POST'])
@auth_required
def create_credit():
    d = request.json or {}
    if not fk(d.get('cliente_id')) or not d.get('monto_total'): return jsonify(error='Cliente y monto requeridos'), 400
    dias = int(d.get('dias', db.fetchone("SELECT valor FROM configuracion WHERE clave='dias_credito_default'")['valor'] or 30))
    vencimiento = (datetime.now() + timedelta(days=dias)).strftime('%Y-%m-%d')
    monto = float(d['monto_total'])
    c = db.execute("INSERT INTO cuentas_por_cobrar (cliente_id,venta_id,monto_total,saldo,fecha_vencimiento,nota) VALUES (?,?,?,?,?,?)",
        [fk(d['cliente_id']), fk(d.get('venta_id')), monto, monto, vencimiento, d.get('nota')])
    return jsonify(db.fetchone('SELECT * FROM cuentas_por_cobrar WHERE id=?', [c.lastrowid])), 201

@app.route('/api/credits/<int:cid>/payment', methods=['POST'])
@auth_required
def add_payment(cid):
    d = request.json or {}
    cuenta = db.fetchone('SELECT * FROM cuentas_por_cobrar WHERE id=?', [cid])
    if not cuenta: return jsonify(error='Cuenta no encontrada'), 404
    monto = float(d.get('monto',0))
    if monto <= 0: return jsonify(error='Monto invalido'), 400
    if monto > float(cuenta['saldo']): monto = float(cuenta['saldo'])
    db.execute('INSERT INTO abonos_credito (cuenta_id,monto,metodo_pago,usuario_id,nota) VALUES (?,?,?,?,?)',
        [cid, monto, d.get('metodo_pago','efectivo'), request.user['id'], d.get('nota')])
    nuevo_pagado = float(cuenta['monto_pagado']) + monto
    nuevo_saldo = float(cuenta['monto_total']) - nuevo_pagado
    estado = 'pagada' if nuevo_saldo <= 0 else 'parcial'
    db.execute("UPDATE cuentas_por_cobrar SET monto_pagado=?,saldo=?,estado=?,updated_at=datetime('now','localtime') WHERE id=?",
        [nuevo_pagado, max(0,nuevo_saldo), estado, cid])
    return jsonify(ok=True, saldo_restante=max(0,nuevo_saldo), estado=estado)

@app.route('/api/credits/<int:cid>/payments')
@auth_required
def get_payments(cid):
    return jsonify(db.fetchall("""SELECT a.*,u.nombre_completo AS usuario_nombre FROM abonos_credito a
        LEFT JOIN usuarios u ON a.usuario_id=u.id WHERE a.cuenta_id=? ORDER BY a.created_at DESC""", [cid]))

@app.route('/api/clients/<int:cid>/balance')
@auth_required
def client_balance(cid):
    return jsonify(db.fetchone("SELECT COALESCE(SUM(saldo),0) AS deuda_total, COUNT(*) AS cuentas_pendientes FROM cuentas_por_cobrar WHERE cliente_id=? AND estado IN ('pendiente','parcial')", [cid]))

# ============= PURCHASES =============
@app.route('/api/purchases/suppliers')
@auth_required
def get_suppliers():
    q = 'SELECT * FROM proveedores WHERE activo=1'; params = []
    if request.args.get('search'):
        s = f"%{request.args['search']}%"; q += ' AND (nombre LIKE ? OR contacto LIKE ? OR rfc LIKE ?)'; params += [s,s,s]
    q += ' ORDER BY nombre'
    return jsonify(db.fetchall(q, params))

@app.route('/api/purchases/suppliers', methods=['POST'])
@auth_required
def create_supplier():
    d = request.json or {}
    if not d.get('nombre'): return jsonify(error='Nombre requerido'), 400
    c = db.execute('INSERT INTO proveedores (nombre,contacto,telefono,email,rfc,direccion,notas) VALUES (?,?,?,?,?,?,?)',
        [d['nombre'],d.get('contacto'),d.get('telefono'),d.get('email'),d.get('rfc'),d.get('direccion'),d.get('notas')])
    return jsonify(db.fetchone('SELECT * FROM proveedores WHERE id=?', [c.lastrowid])), 201

@app.route('/api/purchases/suppliers/<int:sid>', methods=['PUT'])
@auth_required
def update_supplier(sid):
    d = request.json or {}
    db.execute('UPDATE proveedores SET nombre=?,contacto=?,telefono=?,email=?,rfc=?,direccion=?,notas=? WHERE id=?',
        [d.get('nombre'),d.get('contacto'),d.get('telefono'),d.get('email'),d.get('rfc'),d.get('direccion'),d.get('notas'),sid])
    return jsonify(db.fetchone('SELECT * FROM proveedores WHERE id=?', [sid]))

@app.route('/api/purchases/suppliers/<int:sid>', methods=['DELETE'])
@auth_required
def delete_supplier(sid):
    db.execute('UPDATE proveedores SET activo=0 WHERE id=?', [sid]); return jsonify(ok=True)

@app.route('/api/purchases')
@auth_required
def get_purchases():
    q = """SELECT c.*,COALESCE(p.nombre,'Sin proveedor') AS proveedor_nombre,u.nombre_completo AS usuario_nombre,
           (SELECT COUNT(*) FROM detalles_compra WHERE compra_id=c.id) AS num_productos
           FROM compras c LEFT JOIN proveedores p ON c.proveedor_id=p.id JOIN usuarios u ON c.usuario_id=u.id WHERE 1=1"""
    params = []
    if request.args.get('from'): q+=' AND c.created_at>=?'; params.append(request.args['from'])
    if request.args.get('to'): q+=' AND c.created_at<=?'; params.append(request.args['to']+' 23:59:59')
    q += ' ORDER BY c.created_at DESC LIMIT 100'
    return jsonify(compras=db.fetchall(q, params), total=0, page=1, pages=1)

@app.route('/api/purchases', methods=['POST'])
@auth_required
def create_purchase():
    d = request.json or {}; items = d.get('items', [])
    if not items: return jsonify(error='Items requeridos'), 400
    for item in items:
        pid = fk(item.get('producto_id'))
        if not pid: return jsonify(error='producto_id invalido en items'), 400
        item['producto_id'] = pid
    folio = gen_folio('CMP')
    subtotal = sum(float(i['costo_unitario'])*float(i['cantidad']) for i in items)
    tax_cfg = db.fetchone("SELECT valor FROM configuracion WHERE clave='impuesto'")
    tax_rate = float(tax_cfg['valor'])/100 if tax_cfg and tax_cfg['valor'] else 0
    impuesto = subtotal * tax_rate; total = subtotal + impuesto
    c = db.execute('INSERT INTO compras (folio,proveedor_id,usuario_id,subtotal,impuesto,total,factura_numero,nota) VALUES (?,?,?,?,?,?,?,?)',
        [folio, fk(d.get('proveedor_id')), request.user['id'], round(subtotal), round(impuesto), round(total), d.get('factura_numero'), d.get('nota')])
    compra_id = c.lastrowid
    for item in items:
        item_sub = float(item['costo_unitario']) * float(item['cantidad'])
        db.execute('INSERT INTO detalles_compra (compra_id,producto_id,cantidad,costo_unitario,subtotal) VALUES (?,?,?,?,?)',
            [compra_id, item['producto_id'], item['cantidad'], item['costo_unitario'], round(item_sub)])
        prod = db.fetchone('SELECT stock,costo,precio FROM productos WHERE id=?', [item['producto_id']])
        if prod:
            stock_ant = float(prod['stock']); stock_new = stock_ant + float(item['cantidad'])
            old_cost = float(prod['costo']); new_cost = float(item['costo_unitario'])
            db.execute('UPDATE productos SET stock=?,costo=? WHERE id=?', [stock_new, new_cost, item['producto_id']])
            db.execute("INSERT INTO movimientos_inventario (producto_id,tipo,cantidad,stock_anterior,stock_nuevo,referencia,usuario_id) VALUES (?,'compra',?,?,?,?,?)",
                [item['producto_id'], item['cantidad'], stock_ant, stock_new, f'Compra {folio}', request.user['id']])
            if old_cost != new_cost:
                db.execute("INSERT INTO historial_precios (producto_id,precio_anterior,precio_nuevo,costo_anterior,costo_nuevo,usuario_id,motivo) VALUES (?,?,?,?,?,?,?)",
                    [item['producto_id'], float(prod['precio']), float(prod['precio']), old_cost, new_cost, request.user['id'], f'Compra {folio}'])
    check_stock_alerts()
    return jsonify(ok=True, compra_id=compra_id, folio=folio), 201

@app.route('/api/purchases/<int:pid>')
@auth_required
def get_purchase(pid):
    compra = db.fetchone("""SELECT c.*,COALESCE(p.nombre,'Sin proveedor') AS proveedor_nombre,u.nombre_completo AS usuario_nombre
        FROM compras c LEFT JOIN proveedores p ON c.proveedor_id=p.id JOIN usuarios u ON c.usuario_id=u.id WHERE c.id=?""", [pid])
    if not compra: return jsonify(error='No encontrada'), 404
    items = db.fetchall('SELECT dc.*,pr.nombre AS producto_nombre,pr.codigo_barra FROM detalles_compra dc JOIN productos pr ON dc.producto_id=pr.id WHERE dc.compra_id=?', [pid])
    compra['items'] = items
    return jsonify(compra=compra)

# ============= CASH REGISTER (FIXED - Per user session) =============
@app.route('/api/cashregister/current')
@auth_required
def cash_current():
    r = db.fetchone("""SELECT a.*,u.nombre_completo AS usuario_nombre 
        FROM aperturas_caja a JOIN usuarios u ON a.usuario_id=u.id 
        WHERE a.estado='abierta' AND a.usuario_id=? 
        ORDER BY a.id DESC LIMIT 1""", [request.user['id']])
    if r:
        r['monto_inicial'] = r.get('monto_apertura', 0)
        r['fecha_apertura'] = r.get('abierta_at', '')
        r['fecha_cierre'] = r.get('cerrada_at', '')
    return jsonify(r) if r else jsonify(None)

@app.route('/api/cashregister/open', methods=['POST'])
@auth_required
def cash_open():
    d = request.json or {}
    existing = db.fetchone("SELECT id FROM aperturas_caja WHERE usuario_id=? AND estado='abierta'", [request.user['id']])
    if existing: return jsonify(error='Ya tiene caja abierta'), 400
    monto = float(d.get('monto_inicial', d.get('monto_apertura', 0)))
    c = db.execute('INSERT INTO aperturas_caja (usuario_id,monto_apertura,nota_apertura) VALUES (?,?,?)',
        [request.user['id'], monto, d.get('nota_apertura', d.get('nota', ''))])
    row = db.fetchone('SELECT * FROM aperturas_caja WHERE id=?', [c.lastrowid])
    if row:
        row['monto_inicial'] = row.get('monto_apertura', 0)
        row['fecha_apertura'] = row.get('abierta_at', '')
    log_activity(request.user['id'], 'abrir_caja', f'Monto inicial: ${monto:,.0f}')
    return jsonify(row), 201

# ★★★ FIXED: Cash register close with CORRECT per-user sales calculation ★★★
@app.route('/api/cashregister/close', methods=['POST'])
@auth_required
def cash_close():
    d = request.json or {}
    caja = db.fetchone("SELECT * FROM aperturas_caja WHERE usuario_id=? AND estado='abierta'", [request.user['id']])
    if not caja: return jsonify(error='No hay caja abierta'), 400
    
    # ★ FIXED: Get sales for THIS USER since THIS cash register was opened
    ventas = db.fetchall("""
        SELECT metodo_pago, SUM(total) AS t, COUNT(*) AS c 
        FROM ventas 
        WHERE usuario_id=? AND estado='completada' AND created_at>=?
        GROUP BY metodo_pago
    """, [request.user['id'], caja['abierta_at']])
    
    v_efe = v_tar = v_tra = total_v = 0; num_v = 0
    for v in ventas:
        t = float(v['t']); c = int(v['c']); num_v += c; total_v += t
        if v['metodo_pago'] == 'efectivo': v_efe = t
        elif v['metodo_pago'] == 'tarjeta': v_tar = t
        elif v['metodo_pago'] == 'transferencia': v_tra = t
    
    monto_cierre = float(d.get('monto_cierre', 0))
    esperado = float(caja['monto_apertura']) + v_efe
    diferencia = monto_cierre - esperado
    
    db.execute("""UPDATE aperturas_caja SET estado='cerrada',monto_cierre=?,ventas_efectivo=?,ventas_tarjeta=?,
        ventas_transferencia=?,total_ventas=?,num_ventas=?,diferencia=?,nota_cierre=?,cerrada_at=datetime('now','localtime') WHERE id=?""",
        [monto_cierre, v_efe, v_tar, v_tra, total_v, num_v, diferencia, d.get('nota_cierre'), caja['id']])
    
    row = db.fetchone('SELECT * FROM aperturas_caja WHERE id=?', [caja['id']])
    if row:
        row['monto_inicial'] = row.get('monto_apertura', 0)
        row['fecha_apertura'] = row.get('abierta_at', '')
        row['fecha_cierre'] = row.get('cerrada_at', '')
    
    log_activity(request.user['id'], 'cerrar_caja', f'Diferencia: ${diferencia:,.0f}')
    return jsonify(row)

# ★★★ NEW: Cash register preview - per user, real-time sales data ★★★
@app.route('/api/cashregister/preview')
@auth_required
def cash_preview():
    """Get real-time sales data for current open cash register"""
    caja = db.fetchone("SELECT * FROM aperturas_caja WHERE usuario_id=? AND estado='abierta'", [request.user['id']])
    if not caja: return jsonify(error='No hay caja abierta'), 400
    
    ventas = db.fetchall("""
        SELECT metodo_pago, SUM(total) AS t, COUNT(*) AS c 
        FROM ventas 
        WHERE usuario_id=? AND estado='completada' AND created_at>=?
        GROUP BY metodo_pago
    """, [request.user['id'], caja['abierta_at']])
    
    canceladas = db.fetchone("""
        SELECT COUNT(*) AS c FROM ventas 
        WHERE usuario_id=? AND estado='cancelada' AND created_at>=?
    """, [request.user['id'], caja['abierta_at']])
    
    v_efe = v_tar = v_tra = total_v = 0; num_v = 0
    for v in ventas:
        t = float(v['t']); c = int(v['c']); num_v += c; total_v += t
        if v['metodo_pago'] == 'efectivo': v_efe = t
        elif v['metodo_pago'] == 'tarjeta': v_tar = t
        elif v['metodo_pago'] == 'transferencia': v_tra = t
    
    esperado = float(caja['monto_apertura']) + v_efe
    
    return jsonify(
        ventas_efectivo=v_efe,
        ventas_tarjeta=v_tar,
        ventas_transferencia=v_tra,
        total_ventas=total_v,
        num_ventas=num_v,
        ventas_canceladas=canceladas['c'] if canceladas else 0,
        monto_apertura=float(caja['monto_apertura']),
        esperado_en_caja=esperado,
        abierta_at=caja['abierta_at']
    )

@app.route('/api/cashregister/history')
@auth_required
def cash_history():
    # Admin/supervisor see all, cajero sees only their own
    if request.user.get('rol') == 'cajero':
        rows = db.fetchall("""SELECT a.*,u.nombre_completo AS usuario_nombre FROM aperturas_caja a
            JOIN usuarios u ON a.usuario_id=u.id WHERE a.usuario_id=? ORDER BY a.abierta_at DESC LIMIT 50""", [request.user['id']])
    else:
        rows = db.fetchall("""SELECT a.*,u.nombre_completo AS usuario_nombre FROM aperturas_caja a
            JOIN usuarios u ON a.usuario_id=u.id ORDER BY a.abierta_at DESC LIMIT 50""")
    for r in rows:
        r['monto_inicial'] = r.get('monto_apertura', 0)
        r['fecha_apertura'] = r.get('abierta_at', '')
        r['fecha_cierre'] = r.get('cerrada_at', '')
    return jsonify(rows)

@app.route('/api/cashregister/closings')
@auth_required
def get_closings():
    return jsonify(db.fetchall("""SELECT cp.*,u.nombre_completo AS usuario_nombre FROM cierres_periodo cp
        JOIN usuarios u ON cp.usuario_id=u.id ORDER BY cp.created_at DESC LIMIT 50"""))

@app.route('/api/cashregister/closings', methods=['POST'])
@auth_required
def create_closing():
    d = request.json or {}; fi = d.get('fecha_inicio'); ff = d.get('fecha_fin')
    if not fi or not ff: return jsonify(error='Fechas requeridas'), 400
    ventas = db.fetchone("SELECT COALESCE(SUM(total),0) AS t, COALESCE(SUM(descuento),0) AS d, COALESCE(SUM(impuesto),0) AS i, COUNT(*) AS c FROM ventas WHERE estado='completada' AND created_at>=? AND created_at<=?", [fi, ff+' 23:59:59'])
    desc_items = db.fetchone("""SELECT COALESCE(SUM(dv.descuento_monto),0) AS d FROM detalles_venta dv 
        JOIN ventas v ON dv.venta_id=v.id WHERE v.estado='completada' AND v.created_at>=? AND v.created_at<=?""", [fi, ff+' 23:59:59'])
    total_descuentos = float(ventas['d']) + float(desc_items['d'])
    compras = db.fetchone("SELECT COALESCE(SUM(total),0) AS t, COUNT(*) AS c FROM compras WHERE created_at>=? AND created_at<=?", [fi, ff+' 23:59:59'])
    canc = db.fetchone("SELECT COUNT(*) AS c FROM ventas WHERE estado='cancelada' AND created_at>=? AND created_at<=?", [fi, ff+' 23:59:59'])
    c = db.execute("""INSERT INTO cierres_periodo (usuario_id,periodo,fecha_inicio,fecha_fin,total_ventas,total_compras,
        total_descuentos,total_impuestos,ventas_canceladas,num_ventas,num_compras,utilidad_bruta,notas) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        [request.user['id'], fi[:7], fi, ff, ventas['t'], compras['t'], total_descuentos, ventas['i'],
         canc['c'], ventas['c'], compras['c'], float(ventas['t'])-float(compras['t']), d.get('notas')])
    log_activity(request.user['id'], 'cierre_periodo', f'{fi} al {ff}')
    return jsonify(db.fetchone('SELECT * FROM cierres_periodo WHERE id=?', [c.lastrowid])), 201

@app.route('/api/cashregister/closings/<int:cid>', methods=['DELETE'])
@auth_required
def delete_closing(cid):
    db.execute('DELETE FROM cierres_periodo WHERE id=?', [cid]); return jsonify(ok=True)

# ============= REPORTS =============
@app.route('/api/reports/dashboard')
@auth_required
def dashboard():
    today = datetime.now().strftime('%Y-%m-%d'); month_start = datetime.now().strftime('%Y-%m-01')
    
    # For cajeros, show only their sales
    user_filter = ''
    params_today = [today]
    params_month = [month_start]
    if request.user.get('rol') == 'cajero':
        user_filter = ' AND usuario_id=?'
        params_today.append(request.user['id'])
        params_month.append(request.user['id'])
    
    v_today = db.fetchone(f"SELECT COALESCE(SUM(total),0) AS t, COUNT(*) AS c FROM ventas WHERE estado='completada' AND created_at>=?{user_filter}", params_today)
    v_month = db.fetchone(f"SELECT COALESCE(SUM(total),0) AS t, COUNT(*) AS c FROM ventas WHERE estado='completada' AND created_at>=?{user_filter}", params_month)
    low = db.fetchone("SELECT COUNT(*) AS c FROM productos WHERE activo=1 AND stock<=stock_minimo")
    total_prod = db.fetchone("SELECT COUNT(*) AS c FROM productos WHERE activo=1")
    recent = db.fetchall(f"SELECT v.*,u.nombre_completo AS usuario_nombre FROM ventas v JOIN usuarios u ON v.usuario_id=u.id WHERE 1=1{' AND v.usuario_id='+str(request.user['id']) if request.user.get('rol')=='cajero' else ''} ORDER BY v.created_at DESC LIMIT 5")
    top = db.fetchall("""SELECT p.nombre,SUM(dv.cantidad) AS total_qty,SUM(dv.subtotal) AS total_revenue
        FROM detalles_venta dv JOIN productos p ON dv.producto_id=p.id JOIN ventas v ON dv.venta_id=v.id
        WHERE v.estado='completada' AND v.created_at>=? GROUP BY p.id ORDER BY total_qty DESC LIMIT 5""", [month_start])
    credits = db.fetchone("SELECT COALESCE(SUM(saldo),0) AS total FROM cuentas_por_cobrar WHERE estado IN ('pendiente','parcial')")
    alerts = db.fetchone("SELECT COUNT(*) AS c FROM alertas_stock WHERE leida=0")
    trend = db.fetchall("""SELECT DATE(created_at) AS fecha, SUM(total) AS total, COUNT(*) AS num
        FROM ventas WHERE estado='completada' AND created_at>=date('now','-7 days')
        GROUP BY DATE(created_at) ORDER BY fecha""")
    return jsonify(ventas_hoy=v_today['t'], num_ventas_hoy=v_today['c'], ventas_mes=v_month['t'],
        num_ventas_mes=v_month['c'], productos_stock_bajo=low['c'], total_productos=total_prod['c'],
        ventas_recientes=recent, productos_top=top, creditos_pendientes=credits['total'],
        alertas_pendientes=alerts['c'], tendencia_7dias=trend)

@app.route('/api/reports/period-summary')
@auth_required
def period_summary():
    fi = request.args.get('desde',''); ff = request.args.get('hasta','')
    if not fi or not ff: return jsonify(error='Fechas requeridas'), 400
    ventas = db.fetchone("SELECT COALESCE(SUM(total),0) AS t, COUNT(*) AS c FROM ventas WHERE estado='completada' AND created_at>=? AND created_at<=?", [fi, ff+' 23:59:59'])
    compras = db.fetchone("SELECT COALESCE(SUM(total),0) AS t, COUNT(*) AS c FROM compras WHERE created_at>=? AND created_at<=?", [fi, ff+' 23:59:59'])
    canc = db.fetchone("SELECT COUNT(*) AS c FROM ventas WHERE estado='cancelada' AND created_at>=? AND created_at<=?", [fi, ff+' 23:59:59'])
    return jsonify(total_ventas=ventas['t'], num_ventas=ventas['c'], total_compras=compras['t'],
        num_compras=compras['c'], ventas_canceladas=canc['c'], utilidad=float(ventas['t'])-float(compras['t']))

@app.route('/api/reports/sales-chart')
@auth_required
def sales_chart():
    periodo = request.args.get('periodo', 'semana')
    if periodo == 'semana':
        rows = db.fetchall("""SELECT DATE(created_at) AS label, SUM(total) AS total, COUNT(*) AS num
            FROM ventas WHERE estado='completada' AND created_at>=date('now','-7 days')
            GROUP BY DATE(created_at) ORDER BY label""")
    elif periodo == 'mes':
        rows = db.fetchall("""SELECT DATE(created_at) AS label, SUM(total) AS total, COUNT(*) AS num
            FROM ventas WHERE estado='completada' AND created_at>=date('now','-30 days')
            GROUP BY DATE(created_at) ORDER BY label""")
    elif periodo == 'ano':
        rows = db.fetchall("""SELECT strftime('%Y-%m',created_at) AS label, SUM(total) AS total, COUNT(*) AS num
            FROM ventas WHERE estado='completada' AND created_at>=date('now','-12 months')
            GROUP BY strftime('%Y-%m',created_at) ORDER BY label""")
    else:
        rows = db.fetchall("""SELECT strftime('%H:00',created_at) AS label, SUM(total) AS total, COUNT(*) AS num
            FROM ventas WHERE estado='completada' AND DATE(created_at)=DATE('now','localtime')
            GROUP BY strftime('%H',created_at) ORDER BY label""")
    return jsonify(rows)

@app.route('/api/reports/inventory')
@auth_required
def report_inventory():
    rows = db.fetchall("""SELECT p.id,p.nombre,p.codigo_barra,p.stock,p.stock_minimo,p.costo,p.precio,
        (p.stock*p.costo) AS valor_costo,(p.stock*p.precio) AS valor_venta,
        COALESCE(c.nombre,'Sin categoria') AS categoria
        FROM productos p LEFT JOIN categorias c ON p.categoria_id=c.id WHERE p.activo=1 ORDER BY p.nombre""")
    total_costo = sum(float(r['valor_costo']) for r in rows)
    total_venta = sum(float(r['valor_venta']) for r in rows)
    return jsonify(productos=rows, total_costo=total_costo, total_venta=total_venta)

@app.route('/api/reports/products-ranking')
@auth_required
def products_ranking():
    fr = request.args.get('from', datetime.now().strftime('%Y-%m-01'))
    to = request.args.get('to', datetime.now().strftime('%Y-%m-%d'))
    rows = db.fetchall("""SELECT p.nombre, p.codigo_barra, SUM(dv.cantidad) AS total_vendido, SUM(dv.subtotal) AS total_ingresos
        FROM detalles_venta dv JOIN productos p ON dv.producto_id=p.id JOIN ventas v ON dv.venta_id=v.id
        WHERE v.estado='completada' AND v.created_at>=? AND v.created_at<=?
        GROUP BY p.id ORDER BY total_vendido DESC LIMIT 20""", [fr, to+' 23:59:59'])
    return jsonify(rows)

@app.route('/api/reports/categories')
@auth_required
def report_categories():
    fr = request.args.get('from', datetime.now().strftime('%Y-%m-01'))
    to = request.args.get('to', datetime.now().strftime('%Y-%m-%d'))
    rows = db.fetchall("""SELECT COALESCE(c.nombre,'Sin categoria') AS categoria, SUM(dv.cantidad) AS unidades, SUM(dv.subtotal) AS total
        FROM detalles_venta dv JOIN productos p ON dv.producto_id=p.id LEFT JOIN categorias c ON p.categoria_id=c.id
        JOIN ventas v ON dv.venta_id=v.id WHERE v.estado='completada' AND v.created_at>=? AND v.created_at<=?
        GROUP BY c.id ORDER BY total DESC""", [fr, to+' 23:59:59'])
    return jsonify(rows)

@app.route('/api/reports/inventory-valuation')
@auth_required
def report_inventory_valuation():
    row = db.fetchone("""SELECT COALESCE(SUM(stock * costo),0) AS valor_total, 
        COALESCE(SUM(stock * precio),0) AS valor_venta, COALESCE(SUM(stock),0) AS total_unidades 
        FROM productos WHERE activo=1""")
    return jsonify({'valor_total': rnd(row['valor_total']), 'valor_venta': rnd(row['valor_venta']), 'total_unidades': rnd(row['total_unidades'])})

@app.route('/api/reports/profit-analysis')
@auth_required
def report_profit_analysis():
    fr = request.args.get('from', datetime.now().strftime('%Y-%m-01'))
    to = request.args.get('to', datetime.now().strftime('%Y-%m-%d'))
    row = db.fetchone("""SELECT COALESCE(SUM(dv.subtotal),0) AS ingresos, 
        COALESCE(SUM(dv.cantidad * p.costo),0) AS costos
        FROM detalles_venta dv JOIN productos p ON dv.producto_id=p.id 
        JOIN ventas v ON dv.venta_id=v.id 
        WHERE v.estado='completada' AND v.created_at>=? AND v.created_at<=?""", [fr, to+' 23:59:59'])
    ingresos = rnd(row['ingresos']); costos = rnd(row['costos']); utilidad = rnd(ingresos - costos)
    margen = round((utilidad / ingresos * 100), 1) if ingresos > 0 else 0
    return jsonify({'ingresos': ingresos, 'costos': costos, 'utilidad': utilidad, 'margen_promedio': margen})

@app.route('/api/reports/sales-by-method')
@auth_required
def report_sales_by_method():
    fr = request.args.get('from', datetime.now().strftime('%Y-%m-01'))
    to = request.args.get('to', datetime.now().strftime('%Y-%m-%d'))
    rows = db.fetchall("""SELECT metodo_pago, SUM(total) AS total, COUNT(*) AS cantidad 
        FROM ventas WHERE estado='completada' AND created_at>=? AND created_at<=? 
        GROUP BY metodo_pago ORDER BY total DESC""", [fr, to+' 23:59:59'])
    return jsonify(rows)

@app.route('/api/reports/sales-by-hour')
@auth_required
def report_sales_by_hour():
    fr = request.args.get('from', datetime.now().strftime('%Y-%m-01'))
    to = request.args.get('to', datetime.now().strftime('%Y-%m-%d'))
    rows = db.fetchall("""SELECT CAST(strftime('%H', created_at) AS INTEGER) AS hora, 
        SUM(total) AS total, COUNT(*) AS cantidad 
        FROM ventas WHERE estado='completada' AND created_at>=? AND created_at<=? 
        GROUP BY hora ORDER BY hora""", [fr, to+' 23:59:59'])
    return jsonify(rows)

# ============= EXPORT REPORTS TO EXCEL =============
@app.route('/api/reports/export/<report_type>')
@auth_required
def export_report(report_type):
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    wb = openpyxl.Workbook(); ws = wb.active
    header_font = Font(bold=True, color='FFFFFF', size=11)
    header_fill = PatternFill(start_color='2563EB', end_color='2563EB', fill_type='solid')
    thin_border = Border(left=Side(style='thin'), right=Side(style='thin'), top=Side(style='thin'), bottom=Side(style='thin'))
    fr = request.args.get('from', datetime.now().strftime('%Y-%m-01'))
    to = request.args.get('to', datetime.now().strftime('%Y-%m-%d'))

    if report_type == 'ventas':
        ws.title = 'Reporte Ventas'
        headers = ['Folio','Fecha','Cajero','Cliente','Subtotal','Descuento','Total','Metodo Pago','Estado']
        rows = db.fetchall("""SELECT v.folio,v.created_at,u.nombre_completo,COALESCE(c.nombre,''),v.subtotal,v.descuento,v.total,v.metodo_pago,v.estado,
            (SELECT COALESCE(SUM(descuento_monto),0) FROM detalles_venta WHERE venta_id=v.id) AS descuento_items,
            (SELECT COALESCE(SUM(precio_unitario*cantidad),0) FROM detalles_venta WHERE venta_id=v.id) AS subtotal_bruto
            FROM ventas v JOIN usuarios u ON v.usuario_id=u.id LEFT JOIN clientes c ON v.cliente_id=c.id
            WHERE v.created_at>=? AND v.created_at<=? ORDER BY v.created_at DESC""", [fr, to+' 23:59:59'])
        data = [[r['folio'],r['created_at'],r['nombre_completo'],r.get('nombre',''),float(r['subtotal_bruto']),float(r['descuento_items'])+float(r['descuento']),float(r['total']),r['metodo_pago'],r['estado']] for r in rows]
        filename = f'reporte_ventas_{fr}_{to}.xlsx'
    elif report_type == 'inventario':
        ws.title = 'Inventario'
        headers = ['Producto','Codigo','Stock','Stock Min','Costo','Precio','Valor Costo','Valor Venta']
        rows = db.fetchall("SELECT nombre,codigo_barra,stock,stock_minimo,costo,precio,(stock*costo) AS vc,(stock*precio) AS vv FROM productos WHERE activo=1 ORDER BY nombre")
        data = [[r['nombre'],r['codigo_barra'] or '',float(r['stock']),float(r['stock_minimo']),float(r['costo']),float(r['precio']),float(r['vc']),float(r['vv'])] for r in rows]
        filename = f'inventario_{datetime.now().strftime("%Y%m%d")}.xlsx'
    elif report_type == 'utilidades':
        ws.title = 'Analisis Utilidades'
        headers = ['Producto','Unidades','Ingresos','Costos','Utilidad','Margen %']
        rows = db.fetchall("""SELECT p.nombre, SUM(dv.cantidad) AS u, SUM(dv.subtotal) AS i, SUM(dv.cantidad*p.costo) AS c
            FROM detalles_venta dv JOIN productos p ON dv.producto_id=p.id JOIN ventas v ON dv.venta_id=v.id
            WHERE v.estado='completada' AND v.created_at>=? AND v.created_at<=? GROUP BY p.id ORDER BY (SUM(dv.subtotal)-SUM(dv.cantidad*p.costo)) DESC""", [fr, to+' 23:59:59'])
        data = []
        for r in rows:
            ing = float(r['i']); cos = float(r['c']); uti = ing - cos
            margen = (uti/ing*100) if ing > 0 else 0
            data.append([r['nombre'],float(r['u']),ing,cos,uti,round(margen,1)])
        filename = f'utilidades_{fr}_{to}.xlsx'
    elif report_type == 'creditos':
        ws.title = 'Cuentas por Cobrar'
        headers = ['Cliente','Telefono','Monto Total','Pagado','Saldo','Estado','Vencimiento','Fecha']
        rows = db.fetchall("""SELECT c.nombre,c.telefono,cc.monto_total,cc.monto_pagado,cc.saldo,cc.estado,cc.fecha_vencimiento,cc.created_at
            FROM cuentas_por_cobrar cc JOIN clientes c ON cc.cliente_id=c.id ORDER BY cc.created_at DESC""")
        data = [[r['nombre'],r['telefono'] or '',float(r['monto_total']),float(r['monto_pagado']),float(r['saldo']),r['estado'],r['fecha_vencimiento'] or '',r['created_at']] for r in rows]
        filename = f'creditos_{datetime.now().strftime("%Y%m%d")}.xlsx'
    else:
        return jsonify(error='Tipo de reporte invalido'), 400

    for col, h in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col, value=h)
        cell.font = header_font; cell.fill = header_fill; cell.alignment = Alignment(horizontal='center'); cell.border = thin_border
    for row_idx, row_data in enumerate(data, 2):
        for col_idx, val in enumerate(row_data, 1):
            cell = ws.cell(row=row_idx, column=col_idx, value=val)
            cell.border = thin_border
            if isinstance(val, float): cell.number_format = '#,##0'
    for col in ws.columns:
        max_len = max(len(str(cell.value or '')) for cell in col)
        ws.column_dimensions[col[0].column_letter].width = min(max_len + 3, 40)

    buf = io.BytesIO(); wb.save(buf); buf.seek(0)
    return send_file(buf, mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                     as_attachment=True, download_name=filename)

# ============= BACKUP =============
@app.route('/api/backup', methods=['POST'])
@auth_required
@require_role('admin')
def create_backup():
    os.makedirs(BACKUP_DIR, exist_ok=True)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    filename = f'pospro_backup_{timestamp}.db'
    dest = os.path.join(BACKUP_DIR, filename)
    try:
        shutil.copy2(db.DB_PATH, dest)
        size = os.path.getsize(dest)
        db.execute('INSERT INTO backups (nombre_archivo,tamano_bytes,tipo,usuario_id,ruta) VALUES (?,?,?,?,?)',
            [filename, size, 'manual', request.user['id'], dest])
        log_activity(request.user['id'], 'backup', filename)
        return jsonify(ok=True, filename=filename, size=size)
    except Exception as e: return jsonify(error=str(e)), 500

@app.route('/api/backup/download')
@auth_required
@require_role('admin')
def download_backup():
    os.makedirs(BACKUP_DIR, exist_ok=True)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    filename = f'pospro_backup_{timestamp}.db'
    dest = os.path.join(BACKUP_DIR, filename)
    shutil.copy2(db.DB_PATH, dest)
    return send_file(dest, as_attachment=True, download_name=filename)

@app.route('/api/backup/history')
@auth_required
@require_role('admin')
def backup_history():
    return jsonify(db.fetchall('SELECT * FROM backups ORDER BY created_at DESC LIMIT 50'))

@app.route('/api/backup/restore', methods=['POST'])
@auth_required
@require_role('admin')
def restore_backup():
    f = request.files.get('file')
    if f:
        restore_path = os.path.join(BACKUP_DIR, 'restore_temp.db')
        f.save(restore_path)
    else:
        d = request.json or {}
        filename = d.get('archivo') or d.get('filename')
        if not filename: return jsonify(error='Archivo requerido'), 400
        restore_path = os.path.join(BACKUP_DIR, filename)
        if not os.path.exists(restore_path): return jsonify(error='Backup no encontrado'), 404
    try:
        conn = sqlite3.connect(restore_path)
        conn.execute("SELECT COUNT(*) FROM usuarios")
        conn.close()
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        shutil.copy2(db.DB_PATH, os.path.join(BACKUP_DIR, f'pre_restore_{timestamp}.db'))
        db.close_db()
        shutil.copy2(restore_path, db.DB_PATH)
        if os.path.basename(restore_path) == 'restore_temp.db': os.remove(restore_path)
        return jsonify(ok=True, message='Base de datos restaurada. Reinicie el servidor.')
    except Exception as e:
        if os.path.exists(restore_path) and os.path.basename(restore_path) == 'restore_temp.db': os.remove(restore_path)
        return jsonify(error=f'Archivo invalido: {str(e)}'), 400

# Config
@app.route('/api/reports/config')
@auth_required
def get_config():
    # Filter out sensitive configs
    rows = db.fetchall('SELECT * FROM configuracion')
    return jsonify([r for r in rows if r['clave'] != 'jwt_secret'])

@app.route('/api/reports/config', methods=['PUT'])
@auth_required
@require_role('admin')
def update_config():
    d = request.json or {}
    for k, v in d.items():
        if k == 'jwt_secret': continue  # Prevent JWT secret modification
        db.execute('UPDATE configuracion SET valor=? WHERE clave=?', [v, k])
    return jsonify(ok=True)

# ============= ADMIN =============
@app.route('/api/admin/users')
@auth_required
@require_role('admin')
def admin_users():
    return jsonify(db.fetchall('SELECT id,username,nombre_completo,rol,email,activo,intentos_fallidos,bloqueado_hasta,ultimo_login,created_at FROM usuarios ORDER BY id'))

@app.route('/api/admin/users', methods=['POST'])
@auth_required
@require_role('admin')
def admin_create_user():
    d = request.json or {}
    if not d.get('username') or not d.get('password') or not d.get('nombre_completo'): return jsonify(error='Campos requeridos'), 400
    if len(d['password']) < 6: return jsonify(error='Contraseña minimo 6 caracteres'), 400
    h = hash_password(d['password'])
    try:
        c = db.execute('INSERT INTO usuarios (username,password_hash,nombre_completo,rol,email) VALUES (?,?,?,?,?)',
            [d['username'], h, d['nombre_completo'], d.get('rol','cajero'), d.get('email')])
        log_activity(request.user['id'], 'crear_usuario', f"Usuario: {d['username']}")
        return jsonify(db.fetchone('SELECT id,username,nombre_completo,rol,email FROM usuarios WHERE id=?', [c.lastrowid])), 201
    except: return jsonify(error='Usuario ya existe'), 409

@app.route('/api/admin/users/<int:uid>', methods=['PUT'])
@auth_required
@require_role('admin')
def admin_update_user(uid):
    d = request.json or {}
    if d.get('password'):
        if len(d['password']) < 6: return jsonify(error='Contraseña minimo 6 caracteres'), 400
        h = hash_password(d['password'])
        db.execute('UPDATE usuarios SET nombre_completo=?,rol=?,email=?,password_hash=?,activo=?,intentos_fallidos=0,bloqueado_hasta=NULL WHERE id=?',
            [d.get('nombre_completo'),d.get('rol'),d.get('email'),h,d.get('activo',1),uid])
    else:
        db.execute('UPDATE usuarios SET nombre_completo=?,rol=?,email=?,activo=?,intentos_fallidos=0,bloqueado_hasta=NULL WHERE id=?',
            [d.get('nombre_completo'),d.get('rol'),d.get('email'),d.get('activo',1),uid])
    return jsonify(ok=True)

@app.route('/api/admin/users/<int:uid>', methods=['DELETE'])
@auth_required
@require_role('admin')
def admin_delete_user(uid):
    if uid == request.user['id']: return jsonify(error='No puede eliminarse a si mismo'), 400
    db.execute('UPDATE usuarios SET activo=0 WHERE id=?', [uid]); return jsonify(ok=True)

@app.route('/api/admin/users/<int:uid>/unlock', methods=['POST'])
@auth_required
@require_role('admin')
def admin_unlock_user(uid):
    db.execute('UPDATE usuarios SET intentos_fallidos=0, bloqueado_hasta=NULL WHERE id=?', [uid])
    log_activity(request.user['id'], 'desbloquear_usuario', f'UID: {uid}')
    return jsonify(ok=True)

@app.route('/api/admin/reset-data', methods=['POST'])
@auth_required
@require_role('admin')
def reset_data():
    d = request.json or {}
    if d.get('confirmacion') != 'BORRAR TODO': return jsonify(error='Confirmacion incorrecta'), 400
    try:
        os.makedirs(BACKUP_DIR, exist_ok=True)
        shutil.copy2(db.DB_PATH, os.path.join(BACKUP_DIR, f'pre_reset_{time.strftime("%Y%m%d_%H%M%S")}.db'))
        tables = ['abonos_credito','cuentas_por_cobrar','detalles_venta','detalles_compra',
                  'movimientos_inventario','historial_precios','alertas_stock',
                  'aperturas_caja','cierres_periodo','ventas','compras','log_actividad']
        for t in tables:
            try: db.execute(f'DELETE FROM {t}')
            except: pass
        db.execute('UPDATE productos SET stock=0')
        if d.get('borrar_productos'):
            db.execute('DELETE FROM productos')
            db.execute('DELETE FROM categorias')
        if d.get('borrar_clientes'):
            db.execute("DELETE FROM clientes WHERE nombre != 'CONSUMIDOR FINAL'")
        if d.get('borrar_proveedores'):
            db.execute('DELETE FROM proveedores')
        log_activity(request.user['id'], 'reset_datos', 'Reset completo del sistema')
        return jsonify(ok=True, message='Datos reiniciados')
    except Exception as e: return jsonify(error=str(e)), 500

# Activity Log
@app.route('/api/admin/activity-log')
@auth_required
@require_role('admin')
def activity_log():
    rows = db.fetchall("""SELECT l.*,u.nombre_completo AS usuario_nombre FROM log_actividad l
        LEFT JOIN usuarios u ON l.usuario_id=u.id ORDER BY l.created_at DESC LIMIT 200""")
    return jsonify(rows)

@app.route('/api/admin/db-stats')
@auth_required
@require_role('admin')
def db_stats():
    stats = {}
    for tbl in ['usuarios','productos','categorias','ventas','compras','clientes','proveedores','movimientos_inventario','historial_precios','cuentas_por_cobrar','backups','alertas_stock','log_actividad']:
        try:
            r = db.fetchone(f'SELECT COUNT(*) AS c FROM {tbl}')
            stats[tbl] = r['c']
        except: stats[tbl] = 0
    db_size = os.path.getsize(db.DB_PATH) if os.path.exists(db.DB_PATH) else 0
    return jsonify(tablas=stats, db_size_bytes=db_size, db_size_mb=round(db_size/1024/1024,2))

# Compat routes
@app.route('/api/auth/users')
@auth_required
@require_role('admin')
def auth_users(): return admin_users()

@app.route('/api/auth/users', methods=['POST'])
@auth_required
@require_role('admin')
def auth_create_user(): return admin_create_user()

@app.route('/api/auth/users/<int:uid>', methods=['PUT'])
@auth_required
@require_role('admin')
def auth_update_user(uid): return admin_update_user(uid)

# ============= SPA FALLBACK =============
@app.route('/')
def index(): return send_from_directory(FRONTEND_DIR, 'index.html')

@app.route('/<path:path>')
def spa_fallback(path):
    if path.startswith('api/'): return jsonify(error='Ruta no encontrada'), 404
    full_path = os.path.join(FRONTEND_DIR, path)
    if os.path.isfile(full_path):
        return send_from_directory(os.path.dirname(full_path), os.path.basename(full_path))
    return send_from_directory(FRONTEND_DIR, 'index.html')

@app.errorhandler(Exception)
def handle_error(e):
    print(f'Error: {e}')
    return jsonify(error='Error interno del servidor'), 500

# ============= STARTUP =============
if __name__ == '__main__':
    port = int(os.environ.get('PORT', 4000))
    print(f'\n  ==========================================')
    print(f'  |   POS PRO v3.0 - Mobile Ready          |')
    print(f'  |   http://0.0.0.0:{port}                 |')
    print(f'  ==========================================\n')
    db.init_database()
    check_stock_alerts()
    app.run(host='0.0.0.0', port=port, debug=False, threaded=True)

