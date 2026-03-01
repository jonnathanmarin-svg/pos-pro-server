"""POS PRO v3.0 - Database Module (SQLite) - Enhanced Security & Sessions"""
import sqlite3, os, hashlib, secrets, threading

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'pospro.db')
_local = threading.local()

def get_db():
    if not hasattr(_local, 'conn') or _local.conn is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        _local.conn = sqlite3.connect(DB_PATH, timeout=15)
        _local.conn.row_factory = sqlite3.Row
        _local.conn.execute("PRAGMA journal_mode=WAL")
        _local.conn.execute("PRAGMA foreign_keys=ON")
        _local.conn.execute("PRAGMA busy_timeout=8000")
        _local.conn.execute("PRAGMA synchronous=NORMAL")
        _local.conn.execute("PRAGMA cache_size=-8000")  # 8MB cache
    return _local.conn

def close_db():
    if hasattr(_local, 'conn') and _local.conn:
        _local.conn.close(); _local.conn = None

def execute(sql, params=None):
    db = get_db(); c = db.execute(sql, params or []); db.commit(); return c

def executemany(sql, params_list):
    db = get_db(); c = db.executemany(sql, params_list); db.commit(); return c

def fetchall(sql, params=None):
    return [dict(r) for r in get_db().execute(sql, params or []).fetchall()]

def fetchone(sql, params=None):
    r = get_db().execute(sql, params or []).fetchone(); return dict(r) if r else None

def init_database():
    print('[DB] Inicializando SQLite v3.0...')
    db = get_db()
    tables = [
        """CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            nombre_completo TEXT NOT NULL,
            rol TEXT DEFAULT 'cajero' CHECK(rol IN('admin','cajero','supervisor')),
            email TEXT,
            activo INTEGER DEFAULT 1,
            intentos_fallidos INTEGER DEFAULT 0,
            bloqueado_hasta TEXT,
            ultimo_login TEXT,
            created_at TEXT DEFAULT (datetime('now','localtime')),
            updated_at TEXT DEFAULT (datetime('now','localtime'))
        )""",
        """CREATE TABLE IF NOT EXISTS sesiones_activas (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL,
            ip_address TEXT,
            user_agent TEXT,
            created_at TEXT DEFAULT (datetime('now','localtime')),
            expires_at TEXT,
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
        )""",
        """CREATE TABLE IF NOT EXISTS log_actividad (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER,
            accion TEXT NOT NULL,
            detalle TEXT,
            ip_address TEXT,
            created_at TEXT DEFAULT (datetime('now','localtime')),
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
        )""",
        """CREATE TABLE IF NOT EXISTS clientes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre TEXT NOT NULL,
            telefono TEXT,
            email TEXT,
            rfc TEXT,
            direccion TEXT,
            notas TEXT,
            limite_credito REAL DEFAULT 0,
            activo INTEGER DEFAULT 1,
            created_at TEXT DEFAULT (datetime('now','localtime')),
            updated_at TEXT DEFAULT (datetime('now','localtime'))
        )""",
        """CREATE TABLE IF NOT EXISTS proveedores (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre TEXT NOT NULL,
            contacto TEXT,
            telefono TEXT,
            email TEXT,
            rfc TEXT,
            direccion TEXT,
            notas TEXT,
            activo INTEGER DEFAULT 1,
            created_at TEXT DEFAULT (datetime('now','localtime')),
            updated_at TEXT DEFAULT (datetime('now','localtime'))
        )""",
        """CREATE TABLE IF NOT EXISTS categorias (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre TEXT NOT NULL,
            color TEXT DEFAULT '#2563eb',
            icono TEXT DEFAULT 'TAG',
            activo INTEGER DEFAULT 1,
            created_at TEXT DEFAULT (datetime('now','localtime'))
        )""",
        """CREATE TABLE IF NOT EXISTS productos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            codigo_barra TEXT UNIQUE,
            nombre TEXT NOT NULL,
            descripcion TEXT,
            precio REAL NOT NULL DEFAULT 0,
            costo REAL DEFAULT 0,
            stock REAL DEFAULT 0,
            stock_minimo REAL DEFAULT 5,
            unidad TEXT DEFAULT 'unidad',
            categoria_id INTEGER,
            imagen_url TEXT,
            activo INTEGER DEFAULT 1,
            created_at TEXT DEFAULT (datetime('now','localtime')),
            updated_at TEXT DEFAULT (datetime('now','localtime')),
            FOREIGN KEY (categoria_id) REFERENCES categorias(id) ON DELETE SET NULL
        )""",
        """CREATE TABLE IF NOT EXISTS ventas (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            folio TEXT UNIQUE,
            usuario_id INTEGER NOT NULL,
            cliente_id INTEGER,
            subtotal REAL NOT NULL,
            descuento REAL DEFAULT 0,
            impuesto REAL DEFAULT 0,
            total REAL NOT NULL,
            metodo_pago TEXT DEFAULT 'efectivo',
            monto_recibido REAL DEFAULT 0,
            cambio REAL DEFAULT 0,
            estado TEXT DEFAULT 'completada',
            nota TEXT,
            es_credito INTEGER DEFAULT 0,
            apertura_caja_id INTEGER,
            created_at TEXT DEFAULT (datetime('now','localtime')),
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id),
            FOREIGN KEY (cliente_id) REFERENCES clientes(id) ON DELETE SET NULL,
            FOREIGN KEY (apertura_caja_id) REFERENCES aperturas_caja(id)
        )""",
        """CREATE TABLE IF NOT EXISTS detalles_venta (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            venta_id INTEGER NOT NULL,
            producto_id INTEGER NOT NULL,
            cantidad REAL NOT NULL,
            precio_unitario REAL NOT NULL,
            subtotal REAL NOT NULL,
            descuento_tipo TEXT DEFAULT 'ninguno',
            descuento_valor REAL DEFAULT 0,
            descuento_monto REAL DEFAULT 0,
            FOREIGN KEY (venta_id) REFERENCES ventas(id) ON DELETE CASCADE,
            FOREIGN KEY (producto_id) REFERENCES productos(id)
        )""",
        """CREATE TABLE IF NOT EXISTS compras (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            folio TEXT UNIQUE,
            proveedor_id INTEGER,
            usuario_id INTEGER NOT NULL,
            subtotal REAL DEFAULT 0,
            impuesto REAL DEFAULT 0,
            total REAL DEFAULT 0,
            estado TEXT DEFAULT 'recibida',
            factura_numero TEXT,
            nota TEXT,
            created_at TEXT DEFAULT (datetime('now','localtime')),
            FOREIGN KEY (proveedor_id) REFERENCES proveedores(id),
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
        )""",
        """CREATE TABLE IF NOT EXISTS detalles_compra (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            compra_id INTEGER NOT NULL,
            producto_id INTEGER NOT NULL,
            cantidad REAL NOT NULL,
            costo_unitario REAL NOT NULL,
            subtotal REAL NOT NULL,
            FOREIGN KEY (compra_id) REFERENCES compras(id) ON DELETE CASCADE,
            FOREIGN KEY (producto_id) REFERENCES productos(id)
        )""",
        """CREATE TABLE IF NOT EXISTS aperturas_caja (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER NOT NULL,
            monto_apertura REAL DEFAULT 0,
            monto_cierre REAL,
            ventas_efectivo REAL DEFAULT 0,
            ventas_tarjeta REAL DEFAULT 0,
            ventas_transferencia REAL DEFAULT 0,
            total_ventas REAL DEFAULT 0,
            diferencia REAL DEFAULT 0,
            num_ventas INTEGER DEFAULT 0,
            estado TEXT DEFAULT 'abierta',
            nota_apertura TEXT,
            nota_cierre TEXT,
            abierta_at TEXT DEFAULT (datetime('now','localtime')),
            cerrada_at TEXT,
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
        )""",
        """CREATE TABLE IF NOT EXISTS cierres_periodo (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER NOT NULL,
            periodo TEXT NOT NULL,
            fecha_inicio TEXT NOT NULL,
            fecha_fin TEXT NOT NULL,
            total_ventas REAL DEFAULT 0,
            total_compras REAL DEFAULT 0,
            total_descuentos REAL DEFAULT 0,
            total_impuestos REAL DEFAULT 0,
            ventas_canceladas INTEGER DEFAULT 0,
            num_ventas INTEGER DEFAULT 0,
            num_compras INTEGER DEFAULT 0,
            utilidad_bruta REAL DEFAULT 0,
            notas TEXT,
            estado TEXT DEFAULT 'cerrado',
            created_at TEXT DEFAULT (datetime('now','localtime')),
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
        )""",
        """CREATE TABLE IF NOT EXISTS movimientos_inventario (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            producto_id INTEGER NOT NULL,
            tipo TEXT NOT NULL,
            cantidad REAL NOT NULL,
            stock_anterior REAL NOT NULL,
            stock_nuevo REAL NOT NULL,
            referencia TEXT,
            usuario_id INTEGER,
            nota TEXT,
            created_at TEXT DEFAULT (datetime('now','localtime')),
            FOREIGN KEY (producto_id) REFERENCES productos(id),
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
        )""",
        """CREATE TABLE IF NOT EXISTS configuracion (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            clave TEXT UNIQUE NOT NULL,
            valor TEXT,
            descripcion TEXT
        )""",
        """CREATE TABLE IF NOT EXISTS historial_precios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            producto_id INTEGER NOT NULL,
            precio_anterior REAL NOT NULL,
            precio_nuevo REAL NOT NULL,
            costo_anterior REAL DEFAULT 0,
            costo_nuevo REAL DEFAULT 0,
            usuario_id INTEGER,
            motivo TEXT,
            created_at TEXT DEFAULT (datetime('now','localtime')),
            FOREIGN KEY (producto_id) REFERENCES productos(id),
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
        )""",
        """CREATE TABLE IF NOT EXISTS cuentas_por_cobrar (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cliente_id INTEGER NOT NULL,
            venta_id INTEGER,
            monto_total REAL NOT NULL,
            monto_pagado REAL DEFAULT 0,
            saldo REAL NOT NULL,
            estado TEXT DEFAULT 'pendiente',
            fecha_vencimiento TEXT,
            nota TEXT,
            created_at TEXT DEFAULT (datetime('now','localtime')),
            updated_at TEXT DEFAULT (datetime('now','localtime')),
            FOREIGN KEY (cliente_id) REFERENCES clientes(id),
            FOREIGN KEY (venta_id) REFERENCES ventas(id)
        )""",
        """CREATE TABLE IF NOT EXISTS abonos_credito (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cuenta_id INTEGER NOT NULL,
            monto REAL NOT NULL,
            metodo_pago TEXT DEFAULT 'efectivo',
            usuario_id INTEGER,
            nota TEXT,
            created_at TEXT DEFAULT (datetime('now','localtime')),
            FOREIGN KEY (cuenta_id) REFERENCES cuentas_por_cobrar(id),
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
        )""",
        """CREATE TABLE IF NOT EXISTS backups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre_archivo TEXT NOT NULL,
            tamano_bytes INTEGER,
            tipo TEXT DEFAULT 'manual',
            usuario_id INTEGER,
            ruta TEXT,
            created_at TEXT DEFAULT (datetime('now','localtime')),
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
        )""",
        """CREATE TABLE IF NOT EXISTS alertas_stock (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            producto_id INTEGER NOT NULL,
            tipo TEXT DEFAULT 'stock_bajo',
            mensaje TEXT,
            leida INTEGER DEFAULT 0,
            created_at TEXT DEFAULT (datetime('now','localtime')),
            FOREIGN KEY (producto_id) REFERENCES productos(id)
        )""",
    ]
    for sql in tables: db.execute(sql)
    
    indices = [
        "CREATE INDEX IF NOT EXISTS idx_prod_cb ON productos(codigo_barra)",
        "CREATE INDEX IF NOT EXISTS idx_prod_cat ON productos(categoria_id)",
        "CREATE INDEX IF NOT EXISTS idx_vent_f ON ventas(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_vent_uid ON ventas(usuario_id)",
        "CREATE INDEX IF NOT EXISTS idx_vent_caja ON ventas(apertura_caja_id)",
        "CREATE INDEX IF NOT EXISTS idx_dv_v ON detalles_venta(venta_id)",
        "CREATE INDEX IF NOT EXISTS idx_mov_p ON movimientos_inventario(producto_id)",
        "CREATE INDEX IF NOT EXISTS idx_cli_n ON clientes(nombre)",
        "CREATE INDEX IF NOT EXISTS idx_comp_p ON compras(proveedor_id)",
        "CREATE INDEX IF NOT EXISTS idx_hp_pid ON historial_precios(producto_id)",
        "CREATE INDEX IF NOT EXISTS idx_cpc_cli ON cuentas_por_cobrar(cliente_id)",
        "CREATE INDEX IF NOT EXISTS idx_cpc_est ON cuentas_por_cobrar(estado)",
        "CREATE INDEX IF NOT EXISTS idx_abono_cta ON abonos_credito(cuenta_id)",
        "CREATE INDEX IF NOT EXISTS idx_apertura_uid ON aperturas_caja(usuario_id)",
        "CREATE INDEX IF NOT EXISTS idx_apertura_estado ON aperturas_caja(estado)",
        "CREATE INDEX IF NOT EXISTS idx_sesion_uid ON sesiones_activas(usuario_id)",
        "CREATE INDEX IF NOT EXISTS idx_log_uid ON log_actividad(usuario_id)",
    ]
    for idx in indices:
        try: db.execute(idx)
        except: pass
    
    # Migrations for existing installations
    migrations = [
        ("ventas", "es_credito", "ALTER TABLE ventas ADD COLUMN es_credito INTEGER DEFAULT 0"),
        ("ventas", "apertura_caja_id", "ALTER TABLE ventas ADD COLUMN apertura_caja_id INTEGER"),
        ("detalles_venta", "descuento_tipo", "ALTER TABLE detalles_venta ADD COLUMN descuento_tipo TEXT DEFAULT 'ninguno'"),
        ("detalles_venta", "descuento_valor", "ALTER TABLE detalles_venta ADD COLUMN descuento_valor REAL DEFAULT 0"),
        ("detalles_venta", "descuento_monto", "ALTER TABLE detalles_venta ADD COLUMN descuento_monto REAL DEFAULT 0"),
        ("clientes", "limite_credito", "ALTER TABLE clientes ADD COLUMN limite_credito REAL DEFAULT 0"),
        ("usuarios", "intentos_fallidos", "ALTER TABLE usuarios ADD COLUMN intentos_fallidos INTEGER DEFAULT 0"),
        ("usuarios", "bloqueado_hasta", "ALTER TABLE usuarios ADD COLUMN bloqueado_hasta TEXT"),
    ]
    for tbl, col, sql in migrations:
        try:
            cols = [r[1] for r in db.execute(f"PRAGMA table_info({tbl})").fetchall()]
            if col not in cols: db.execute(sql); print(f'[DB] Migration: {tbl}.{col}')
        except: pass
    
    db.commit()
    print('[DB] 22 tablas OK')
    seed_if_empty()
    ensure_config()

def seed_if_empty():
    r = fetchone('SELECT COUNT(*) AS c FROM usuarios')
    if r['c'] > 0: return
    print('[DB] Seeding...')
    def _hash(pw):
        salt = secrets.token_hex(16)
        h = hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 100000).hex()
        return f"{salt}${h}"
    db = get_db()
    db.execute("INSERT INTO usuarios (username,password_hash,nombre_completo,rol,email) VALUES ('admin',?,'Administrador','admin','admin@pospro.com')", [_hash('admin123')])
    db.execute("INSERT INTO usuarios (username,password_hash,nombre_completo,rol,email) VALUES ('cajero1',?,'Cajero Principal','cajero','cajero@pospro.com')", [_hash('cajero123')])
    db.execute("INSERT INTO usuarios (username,password_hash,nombre_completo,rol,email) VALUES ('supervisor1',?,'Supervisor Tienda','supervisor','super@pospro.com')", [_hash('supervisor123')])
    for c in [('Bebidas','#3b82f6','BEB'),('Snacks','#f59e0b','SNK'),('Lacteos','#8b5cf6','LAC'),('Panaderia','#f97316','PAN'),('Limpieza','#10b981','LIM'),('Abarrotes','#2563eb','ABR'),('Frutas y Verduras','#22c55e','FRU'),('Carnes','#dc2626','CAR')]:
        db.execute("INSERT INTO categorias (nombre,color,icono) VALUES (?,?,?)", c)
    for p in [('7701000112345','Coca-Cola 600ml','Gaseosa 600ml',3500,2200,48,10,'unidad',1),('7701000112346','Agua Cristal 600ml','Agua purificada',2000,1000,60,15,'unidad',1),('7701000112347','Jugo Hit Naranja 1L','Jugo naranja',5500,3500,25,8,'unidad',1),('7701000112348','Cerveza Aguila 330ml','Cerveza lager',3800,2500,72,20,'unidad',1),('7701000112349','Cafe Juan Valdez 250g','Cafe premium',18000,12000,15,5,'unidad',6),('7701000212345','Papas Margarita 150g','Papas fritas',5500,3500,30,8,'unidad',2),('7701000212346','Mani Salado 200g','Mani tostado',4500,2800,20,5,'unidad',2),('7701000212347','Galletas Festival 12pk','Galletas surtidas',5000,3000,35,10,'unidad',2),('7701000212348','Chocolatina Jet','Chocolate',2500,1500,18,5,'unidad',2),('7701000312345','Leche Alqueria 1L','Leche entera',4800,3500,40,12,'unidad',3),('7701000312346','Yogurt Alpina 1kg','Yogurt natural',8500,5500,20,5,'unidad',3),('7701000312347','Queso Campesino 500g','Queso fresco',12000,8500,12,5,'unidad',3),('7701000412345','Pan Tajado Bimbo','Pan blanco 600g',7500,4800,20,8,'unidad',4),('7701000412346','Pan de Bono 6und','Pan de bono',6000,3500,10,3,'unidad',4),('7701000412347','Arepa Blanca 5und','Arepa de maiz',4500,2800,30,10,'unidad',4),('7701000512345','Fab Detergente 1kg','Detergente',9500,6500,25,8,'unidad',5),('7701000512346','Axion Lavaloza 750ml','Lavaloza limon',5500,3500,30,10,'unidad',5),('7701000512347','Familia Papel 12r','Papel higienico',18000,12000,40,12,'unidad',5),('7701000612345','Arroz Diana 1kg','Arroz blanco',5000,3500,50,15,'unidad',6),('7701000612346','Frijol Rojo 1kg','Frijol cargamanto',7000,4500,40,10,'unidad',6),('7701000612347','Aceite Girasol 1L','Aceite vegetal',9000,6000,30,10,'unidad',6),('7701000612348','Azucar Manuelita 1kg','Azucar refinada',5500,3800,45,15,'unidad',6),('7701000612349','Sal Refisal 1kg','Sal de mesa',2500,1200,40,10,'unidad',6),('7701000612350','Atun Van Camps 170g','Atun en aceite',7500,5000,50,15,'unidad',6),('7701000712345','Manzana Roja kg','Manzana importada',8500,5500,20,5,'unidad',7),('7701000712346','Platano Maduro kg','Platano harton',3000,1800,25,8,'unidad',7),('7701000712347','Tomate Chonto kg','Tomate chonto',4500,2800,15,5,'unidad',7),('7701000812345','Pechuga Pollo kg','Pechuga pollo',16000,11500,15,5,'unidad',8),('7701000812346','Carne Molida Res kg','Carne molida',22000,16000,10,3,'unidad',8)]:
        db.execute("INSERT INTO productos (codigo_barra,nombre,descripcion,precio,costo,stock,stock_minimo,unidad,categoria_id) VALUES (?,?,?,?,?,?,?,?,?)", p)
    for cl in [('CONSUMIDOR FINAL',None,None,None,None),('Juan Perez Garcia','310-555-0101','juan@email.com','1098765432','Cra 7 #45-12, Bogota'),('Maria Lopez','320-555-0202','maria@email.com','52987654-3','Calle 10 #23-45, Medellin'),('Tienda El Sol SAS','300-555-0303','contacto@elsol.com','900123456-7','Zona Industrial, Cali')]:
        db.execute("INSERT INTO clientes (nombre,telefono,email,rfc,direccion) VALUES (?,?,?,?,?)", cl)
    for pv in [('Distribuidora Nacional SAS','Carlos Ramirez','311-555-0001','ventas@distnacional.com','800123456-1','Bogota'),('Postobon S.A.','Depto Ventas','604-555-0002','pedidos@postobon.com','890903939-5','Medellin'),('Alqueria S.A.','Servicio al Cliente','601-555-0003','pedidos@alqueria.com','860025900-2','Cajica')]:
        db.execute("INSERT INTO proveedores (nombre,contacto,telefono,email,rfc,direccion) VALUES (?,?,?,?,?,?)", pv)
    db.commit()
    print('[DB] Seed OK')

def ensure_config():
    defaults = [
        ('nombre_negocio', 'EL RINCON DEL ASEO', 'Nombre del negocio'),
        ('direccion', 'Cra 15 #80-23, Local 101', 'Direccion'),
        ('telefono', '(601) 555-1234', 'Telefono'),
        ('rfc', '900123456-7', 'NIT'),
        ('impuesto', '0', 'Porcentaje IVA'),
        ('moneda', 'COP', 'Moneda'),
        ('folio_prefijo', 'VTA', 'Prefijo folios'),
        ('ticket_footer', 'Gracias por su compra!', 'Pie ticket'),
        ('ticket_footer_2', 'Cambios con ticket en 15 dias', 'Pie ticket 2'),
        ('backup_auto_hora', '23:00', 'Hora backup auto'),
        ('backup_auto_activo', '1', 'Backup auto activo'),
        ('dias_credito_default', '30', 'Dias credito default'),
        ('alerta_stock_activa', '1', 'Alertas stock activas'),
        ('max_intentos_login', '5', 'Max intentos login antes de bloqueo'),
        ('bloqueo_minutos', '15', 'Minutos de bloqueo tras intentos fallidos'),
    ]
    # Generate JWT secret per installation
    existing = fetchone("SELECT valor FROM configuracion WHERE clave='jwt_secret'")
    if not existing:
        jwt_secret = secrets.token_hex(32)
        execute("INSERT OR IGNORE INTO configuracion (clave,valor,descripcion) VALUES ('jwt_secret',?,'Clave JWT (no modificar)')", [jwt_secret])
    
    for clave, valor, desc in defaults:
        execute("INSERT OR IGNORE INTO configuracion (clave,valor,descripcion) VALUES (?,?,?)", [clave, valor, desc])
    print('[DB] Config OK')
