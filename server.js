const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
const PORT = 4000;

app.use(express.json());

const SECRET_KEY = 'mi_clave_secreta';

const usuarios = [
  { id: 1, nombre: 'Rodolfo', username: 'admin', password: '123456', rol: 'admin' },
  { id: 2, nombre: 'María', username: 'maria', password: 'pass123', rol: 'editor' },
  { id: 3, nombre: 'Juan', username: 'juan', password: 'juan456', rol: 'viewer' }
];

app.post('/login', (req, res) => {
  const { username, password } = req.body;

  // Validar que se envíen credenciales
  if (!username || !password) {
    return res.status(400).json({ 
      error: 'Se requieren username y password' 
    });
  }

  // Buscar usuario en la "base de datos"
  const usuario = usuarios.find(
    u => u.username === username && u.password === password
  );

  if (!usuario) {
    return res.status(401).json({ 
      error: 'Credenciales inválidas' 
    });
  }

  // Crear el payload del token (no incluir información sensible como password)
  const payload = { 
    id: usuario.id, 
    nombre: usuario.nombre,
    username: usuario.username,
    rol: usuario.rol
  };

  // Generar el token con expiración de 1 hora
  const token = jwt.sign(payload, SECRET_KEY, { expiresIn: '1h' });

  // Devolver el token al cliente
  res.json({ 
    mensaje: 'Login exitoso',
    token,
    usuario: {
      id: usuario.id,
      nombre: usuario.nombre,
      username: usuario.username,
      rol: usuario.rol
    }
  });
});

app.get('/perfil', (req, res) => {
  // Obtener el header de autorización
  const authHeader = req.headers['authorization'];
  
  // Extraer el token (formato: "Bearer <token>")
  const token = authHeader && authHeader.split(' ')[1];

  // Validar que existe el token
  if (!token) {
    return res.status(401).json({ 
      error: 'Token no proporcionado. Use el header: Authorization: Bearer <token>' 
    });
  }

  // Verificar el token
  jwt.verify(token, SECRET_KEY, (err, user) => {
    if (err) {
      // Token inválido o expirado
      return res.status(403).json({ 
        error: 'Token inválido o expirado',
        detalle: err.message 
      });
    }

    // Token válido, devolver información del usuario
    res.json({
      mensaje: 'Acceso autorizado',
      perfil: user,
      timestamp: new Date().toISOString()
    });
  });
});

app.get('/publico', (req, res) => {
  res.json({ 
    mensaje: 'Este es un endpoint público, no requiere autenticación',
    timestamp: new Date().toISOString()
  });
});

app.post('/verificar-token', (req, res) => {
  console.log("req.body:", req.body);
  const { token } = req.body;

  if (!token) {
    return res.status(400).json({ 
      error: 'Se requiere un token en el body' 
    });
  }

  try {
    const decoded = jwt.verify(token, SECRET_KEY);
    res.json({
      valido: true,
      mensaje: 'Token válido',
      datos: decoded,
      expira: new Date(decoded.exp * 1000).toISOString()
    });
  } catch (error) {
    res.json({
      valido: false,
      mensaje: 'Token inválido o expirado',
      error: error.message
    });
  }
});

app.get('/usuarios', (req, res) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Token no proporcionado' });
  }

  jwt.verify(token, SECRET_KEY, (err, user) => {
    if (err) {
      return res.status(403).json({ error: 'Token inválido' });
    }

    // Verificar que el usuario tenga rol admin
    if (user.rol !== 'admin') {
      return res.status(403).json({ 
        error: 'Acceso denegado. Se requiere rol de administrador' 
      });
    }

    // Devolver lista de usuarios (sin passwords)
    const usuariosSinPassword = usuarios.map(u => ({
      id: u.id,
      nombre: u.nombre,
      username: u.username,
      rol: u.rol
    }));

    res.json({ usuarios: usuariosSinPassword });
  });
});


app.get('/', (req, res) => {
  res.json({
    titulo: 'API de Práctica JWT',
    descripcion: 'Servidor Express con autenticación mediante JSON Web Tokens',
    endpoints: {
      'POST /login': 'Autenticarse y obtener un token JWT',
      'GET /perfil': 'Obtener información del perfil (requiere token)',
      'GET /publico': 'Endpoint público sin autenticación',
      'POST /verificar-token': 'Verificar la validez de un token',
      'GET /usuarios': 'Listar usuarios (requiere rol admin)'
    },
    instrucciones: {
      login: {
        metodo: 'POST',
        url: 'http://localhost:4000/login',
        body: {
          username: 'admin',
          password: '123456'
        }
      },
      perfil: {
        metodo: 'GET',
        url: 'http://localhost:4000/perfil',
        headers: {
          Authorization: 'Bearer <tu_token_aqui>'
        }
      }
    },
    usuariosPrueba: [
      { username: 'admin', password: '123456', rol: 'admin' },
      { username: 'maria', password: 'pass123', rol: 'editor' },
      { username: 'juan', password: 'juan456', rol: 'viewer' }
    ]
  });
});


app.listen(PORT, () => {
  console.log(`Servidor corriendo en: http://localhost:${PORT}`);
  console.log('\nEndpoints disponibles:');
  console.log('   POST   http://localhost:4000/login');
  console.log('   GET    http://localhost:4000/perfil (requiere token)');
  console.log('   GET    http://localhost:4000/publico');
  console.log('   POST   http://localhost:4000/verificar-token');
  console.log('   GET    http://localhost:4000/usuarios (requiere rol admin)');
  console.log('\nUsuarios de prueba:');
  console.log('   - admin:123456 (rol: admin)');
  console.log('   - maria:pass123 (rol: editor)');
  console.log('   - juan:juan456 (rol: viewer)');
});
