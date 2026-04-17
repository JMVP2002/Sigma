const express = require("express");
const mysql = require("mysql2/promise");
const bcrypt = require("bcryptjs");
const cors = require("cors");
const jwt = require("jsonwebtoken");

const SECRET = "mi_clave_secreta_123"; // cámbiala por una clave segura

const app = express();
app.use(express.json());
app.use(cors());

// 🔧 Configuración de conexión a MySQL
const db = mysql.createPool({
  host: "localhost",
  user: "root",          // cambia por tu usuario de MySQL
  password: "123456",    // cambia por tu contraseña real
  database: "sistema_usuarios",
});

// 🔐 Middleware verificar token
const verificarToken = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) {
    return res.status(401).json({ error: "Token requerido" });
  }

  const token = authHeader.split(" ")[1];
  try {
    const decoded = jwt.verify(token, SECRET);
    req.user = decoded; // { id, rol }
    next();
  } catch {
    return res.status(403).json({ error: "Token inválido" });
  }
};

// 🔐 Middleware solo admin
const soloAdmin = (req, res, next) => {
  if (req.user.rol !== "admin") {
    return res.status(403).json({ error: "Acceso solo para administradores" });
  }
  next();
};

// 🟢 Ruta de login
app.post("/login", async (req, res) => {
  const { usuario, password } = req.body;

  try {
    const [rows] = await db.query("SELECT * FROM usuarios WHERE usuario = ?", [usuario]);

    if (rows.length === 0) return res.status(401).json({ error: "Usuario no encontrado" });

    const user = rows[0];
    const match = await bcrypt.compare(password, user.password);

    if (!match) return res.status(401).json({ error: "Contraseña incorrecta" });

    // 🔑 Generar token con rol
    const token = jwt.sign({ id: user.id, rol: user.rol }, SECRET, { expiresIn: "1h" });

    res.json({ message: "Login exitoso", token, rol: user.rol });
  } catch (err) {
    res.status(500).json({ error: "Error en el servidor" });
  }
});

// 🟢 Crear usuarios (solo admin)
app.post("/usuarios", verificarToken, soloAdmin, async (req, res) => {
  const { nombre, usuario, password, rol } = req.body;

  try {
    const hash = await bcryptjs.hash(password, 10);
    await db.query(
      "INSERT INTO usuarios (nombre, usuario, password, rol) VALUES (?,?,?,?)",
      [nombre, usuario, hash, rol]
    );
    res.json({ message: "Usuario creado" });
  } catch (err) {
    res.status(500).json({ error: "Error al crear usuario" });
  }
});

// 🟢 Listar usuarios (solo admin)
app.get("/usuarios", verificarToken, soloAdmin, async (req, res) => {
  try {
    const [rows] = await db.query("SELECT id, nombre, usuario, rol FROM usuarios");
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: "Error al obtener usuarios" });
  }
});

// 🟢 Ejemplo de ruta accesible para todos los roles
app.get("/perfil", verificarToken, async (req, res) => {
  res.json({ message: `Bienvenido ${req.user.rol}`, user: req.user });
});

// 🚀 Iniciar servidor
const PORT = process.env.PORT || 3001;

app.listen(PORT, () => {
  console.log("Servidor corriendo en puerto", PORT);
});