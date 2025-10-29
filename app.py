from flask import Flask, render_template, request, redirect, url_for, session, g, flash
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import datetime

DATABASE = 'blog.db'

app = Flask(__name__)
app.secret_key = 'cambia_esta_clave_por_una_segura'

# ---------- Función para obtener conexión a la base de datos ----------
def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

# ---------- Crear tablas si no existen ----------
def init_db():
    db = get_db()
    cur = db.cursor()
    cur.executescript('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        user_id INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );
    ''')
    db.commit()

with app.app_context():
    init_db()

# ---------- Decorador login ----------
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

@app.context_processor
def inject_user():
    if 'user_id' in session:
        db = get_db()
        user = db.execute('SELECT id, username FROM users WHERE id = ?', (session['user_id'],)).fetchone()
        return dict(current_user=user)
    return dict(current_user=None)

# ---------- Rutas principales ----------
@app.route('/')
def index():
    db = get_db()
    posts = db.execute(
        'SELECT p.id, p.title, p.content, p.created_at, u.username FROM posts p JOIN users u ON p.user_id = u.id ORDER BY p.created_at DESC'
    ).fetchall()
    return render_template('index.html', posts=posts)

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']

        if not username or not password:
            flash('Username y password son obligatorios', 'error')
            return redirect(url_for('register'))

        db = get_db()
        try:
            pw_hash = generate_password_hash(password)
            db.execute('INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)',
                       (username, pw_hash, datetime.utcnow().isoformat()))
            db.commit()
            flash('Registrado correctamente. Ingresa con tu usuario.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('El nombre de usuario ya existe.', 'error')
            return redirect(url_for('register'))

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        db = get_db()
        user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()

        if user and check_password_hash(user['password_hash'], password):
            session.clear()
            session['user_id'] = user['id']
            flash('Inicio de sesión correcto', 'success')
            return redirect(url_for('dashboard'))

        flash('Usuario o contraseña inválida', 'error')
        return redirect(url_for('login'))

    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('Sesión cerrada', 'success')
    return redirect(url_for('index'))

# ---------- Dashboard ----------
@app.route('/dashboard')
@login_required
def dashboard():
    db = get_db()
    posts = db.execute('SELECT * FROM posts WHERE user_id = ? ORDER BY created_at DESC', (session['user_id'],)).fetchall()
    return render_template('dashboard.html', posts=posts)

@app.route('/create', methods=['GET', 'POST'])
@login_required
def create_post():
    if request.method == 'POST':
        title = request.form['title'].strip()
        content = request.form['content'].strip()

        if not title or not content:
            flash('Título y contenido son obligatorios', 'error')
            return redirect(url_for('create_post'))

        db = get_db()
        db.execute('INSERT INTO posts (title, content, user_id, created_at) VALUES (?, ?, ?, ?)',
                   (title, content, session['user_id'], datetime.utcnow().isoformat()))
        db.commit()
        flash('Post creado correctamente', 'success')
        return redirect(url_for('dashboard'))

    return render_template('create_edit.html', action='Crear')

@app.route('/edit/<int:post_id>', methods=['GET', 'POST'])
@login_required
def edit_post(post_id):
    db = get_db()
    post = db.execute('SELECT * FROM posts WHERE id = ?', (post_id,)).fetchone()

    if not post:
        flash('Post no encontrado', 'error')
        return redirect(url_for('dashboard'))

    if post['user_id'] != session['user_id']:
        flash('No tienes permiso para editar este post', 'error')
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        title = request.form['title'].strip()
        content = request.form['content'].strip()

        if not title or not content:
            flash('Título y contenido son obligatorios', 'error')
            return redirect(url_for('edit_post', post_id=post_id))

        db.execute('UPDATE posts SET title = ?, content = ? WHERE id = ?', (title, content, post_id))
        db.commit()
        flash('Post actualizado correctamente', 'success')
        return redirect(url_for('dashboard'))

    return render_template('create_edit.html', action='Editar', post=post)

@app.route('/delete/<int:post_id>', methods=['POST'])
@login_required
def delete_post(post_id):
    db = get_db()
    post = db.execute('SELECT * FROM posts WHERE id = ?', (post_id,)).fetchone()

    if not post:
        flash('Post no encontrado', 'error')
        return redirect(url_for('dashboard'))

    if post['user_id'] != session['user_id']:
        flash('No tienes permiso para eliminar este post', 'error')
        return redirect(url_for('dashboard'))

    db.execute('DELETE FROM posts WHERE id = ?', (post_id,))
    db.commit()
    flash('Post eliminado correctamente', 'success')
    return redirect(url_for('dashboard'))

if __name__ == '__main__':
    app.run(debug=True)
