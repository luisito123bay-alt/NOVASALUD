
import "dotenv/config";
import express from "express";
import path from "path";
import morgan from "morgan";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { connectDB } from "./db.js";
import User from "./models/User.js";
import Product from "./models/Product.js";
import Sale from "./models/Sale.js";
import PDFDocument from "pdfkit";
import cookieParser from "cookie-parser";
import crypto from "crypto"; 


const IV_LENGTH = 16; 

const ENCRYPTION_KEY = crypto
  .createHash("sha256")
  .update(process.env.TOKEN_ENCRYPTION_KEY || "mi_clave_super_secreta")
  .digest();

function encrypt(text) {
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv("aes-256-cbc", ENCRYPTION_KEY, iv);
  let encrypted = cipher.update(text, "utf8");
  encrypted = Buffer.concat([encrypted, cipher.final()]);
  return iv.toString("hex") + ":" + encrypted.toString("hex");
}

function decrypt(text) {
  const parts = text.split(":");
  const iv = Buffer.from(parts.shift(), "hex");
  const encryptedText = Buffer.from(parts.join(":"), "hex");
  const decipher = crypto.createDecipheriv("aes-256-cbc", ENCRYPTION_KEY, iv);
  let decrypted = decipher.update(encryptedText);
  decrypted = Buffer.concat([decrypted, decipher.final()]);
  return decrypted.toString("utf8");
}

const app = express();
const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || "supersecreto";

await connectDB();

const __dirname = path.resolve();
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));
app.use(cookieParser());
app.use(morgan("dev"));
async function tryRefreshToken() {
  try {
    const res = await fetch("/refresh-token", {
      method: "POST",
      credentials: "include",
    });

    if (res.ok) {
      const data = await res.json();
      console.log("🔄 Token renovado automáticamente:", data);
      const expiresInMs = data.expiresInMs || 6000;
      localStorage.setItem("token_expiration", Date.now() + expiresInMs);
      return true;
    } else {
      showSessionExpired(); 
      return false;
    }
  } catch (err) {
    console.error("❌ Error al intentar refrescar token:", err.message);
    showSessionExpired();
    return false;
  }
}

async function fetchWithAuth(url, options = {}) {
  let res = await fetch(url, { ...options, credentials: "include" });
  if (res.status === 401) {
    console.warn("⚠️ Token expirado, intentando refrescar...");
    const refreshed = await tryRefreshToken();
    if (refreshed) {
      res = await fetch(url, { ...options, credentials: "include" });
    }
  }
  return res;
}

function showSessionExpired() {
  Swal.fire({
    icon: "warning",
    title: "Sesión expirada",
    text: "Por seguridad, debes volver a iniciar sesión.",
    confirmButtonText: "Iniciar sesión",
    allowOutsideClick: false,
  }).then(() => {
    localStorage.clear();
    window.location.href = "/login";
  });
}



export { encrypt, decrypt };


function verifyToken(req, res, next) {
  try {
    let token = null;

    if (req.cookies?.accessToken) {
      token = decrypt(req.cookies.accessToken);
    } else if (req.headers.authorization) {
      token = req.headers.authorization.split(" ")[1];
    } else if (req.query.token) {
      token = req.query.token;
    }

    if (!token) {
      req.user = null;
      return next();
    }

    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    return next();

  } catch (err) {
    console.warn("⚠️ Token inválido o expirado:", err.message);
    res.clearCookie("accessToken");

    if (req.accepts("html")) {
      res.status(401).render("login", {
        error: "⚠️ Tu sesión ha expirado. Por favor, inicia sesión nuevamente."
      });
      return; 
    }

    res.status(401).json({
      message: "⚠️ Tu sesión ha expirado. Por favor, inicia sesión nuevamente."
    });
    return; 
  }
}



function isAdmin(req, res, next) {
  if (!req.user) return res.redirect("/login");
  if (req.user.role !== "admin")
    return res.status(403).send("🚫 Solo administradores");
  next();
}

function isSeller(req, res, next) {
  if (!req.user) return res.redirect("/login");
  if (req.user.role !== "seller")
    return res.status(403).send("🚫 Solo cajeros");
  next();
}


app.get("/", (req, res) => res.redirect("/login"));
app.get("/login", (req, res) => res.render("login", { error: null }));

app.post("/login", async (req, res) => {
  const { username, password } = req.body;
  try {
    const user = await User.findOne({ username });
    if (!user) return res.status(400).json({ message: "Usuario no encontrado" });

    const validPassword = bcrypt.compareSync(password, user.password_hash);
    if (!validPassword)
      return res.status(400).json({ message: "Contraseña incorrecta" });

    const token = jwt.sign(
      { id: user._id, username, role: user.role },
      JWT_SECRET,
      { expiresIn: "20m" }
    );

    const encryptedToken = encrypt(token);

    res.cookie("accessToken", encryptedToken, {
      httpOnly: true,
      sameSite: "Strict",
  maxAge: 20 * 60 * 1000 
    });

    let redirectUrl = "/login"; 
    if (user.role === "admin") redirectUrl = "/dashboard";
    else if (user.role === "seller") redirectUrl = "/caja";

    res.json({
      message: "Inicio de sesión exitoso ✅",
      user: { id: user._id, username: user.username, role: user.role },
      redirect: redirectUrl
    });

  } catch (err) {
    console.error("❌ Error en login:", err.message);
    res.status(500).json({ message: "Error interno del servidor" });
  }
});

app.get("/verify-session", verifyToken, (req, res) => {
  if (!req.user) {
    return res.status(401).json({ message: "TOKEN EXPIRADO" });
  }
  res.json({ valid: true });
});


app.post("/create-admin", async (req, res) => {
  try {
    const username = req.body.username || "admin";
    const password = req.body.password || "admin123";
    const existing = await User.findOne({ username });
    if (existing)
      return res.status(400).json({ message: `⚠️ El usuario '${username}' ya existe` });

    const password_hash = bcrypt.hashSync(password, 10);
    const admin = new User({ username, password_hash, role: "admin" });
    await admin.save();

    res.json({ message: "✅ Administrador creado correctamente", username, password });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post("/create-seller", async (req, res) => {
  try {
    const username = req.body.username || "cajero1";
    const password = req.body.password || "ventas123";
    const existing = await User.findOne({ username });
    if (existing)
      return res.status(400).json({ message: `⚠️ El usuario '${username}' ya existe` });

    const password_hash = bcrypt.hashSync(password, 10);
    const seller = new User({ username, password_hash, role: "seller" });
    await seller.save();

    res.json({ message: "✅ Cajero creado correctamente", username, password });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});


app.get("/caja", verifyToken, isSeller, async (req, res) => {
  try {
    const products = await Product.find().sort("name");

    res.render("cajero", { user: req.user, products });
  } catch (err) {
    console.error("❌ Error cargando la caja:", err.message);
    res.status(500).send("Error al cargar la caja");
  }
});

app.post("/caja/venta", verifyToken, isSeller, async (req, res) => {
  try {
    const { productos, metodoPago } = req.body;

    if (!productos || productos.length === 0)
      return res.status(400).json({ message: "No hay productos seleccionados" });

    let total = 0;
    const detalles = [];

    for (const item of productos) {
      const { sku, cantidad } = item;
      const product = await Product.findOne({ sku });

      if (!product)
        return res.status(404).json({ message: `Producto no encontrado: ${sku}` });

      if (product.stock < cantidad)
        return res.status(400).json({
          message: `Stock insuficiente para ${product.name} (disponible: ${product.stock})`
        });

      const subtotal = cantidad * product.price;
      total += subtotal;

      product.stock -= cantidad;
      await product.save();

      detalles.push({
        producto: product._id,
        sku: product.sku,
        cantidad,
        precioUnitario: product.price,
        subtotal,
        stockActual: product.stock
      });
    }

    const venta = new Sale({
      productos: detalles,
      total,
      metodoPago,
      cajero: req.user.username,
      fechaVenta: new Date(),
    });
    await venta.save();

    res.json({
      message: "✅ Venta registrada correctamente",
      _id: venta._id,
      total,
      productos: detalles
    });

  } catch (err) {
    console.error("❌ Error al registrar venta:", err.message);
    res.status(500).json({ error: err.message });
  }
});

app.get("/venta/:id/pdf", verifyToken, async (req, res) => {
  try {
    const venta = await Sale.findById(req.params.id)
      .populate("productos.producto", "name sku price");

    if (!venta) return res.status(404).send("Venta no encontrada");

    const doc = new PDFDocument({
      size: [300, 600 + venta.productos.length * 20], 
      margins: { top: 20, bottom: 20, left: 20, right: 20 }
    });

    const filename = `venta-${venta._id}.pdf`;
    res.setHeader("Content-disposition", "attachment; filename=" + filename);
    res.setHeader("Content-type", "application/pdf");

    doc.pipe(res);

    doc
      .fontSize(20)
      .fillColor("#00796b")
      .text("NovaSalud", { align: "center" });

    doc
      .moveDown(0.2)
      .fontSize(10)
      .fillColor("#004d40")
      .text("Sistema de Gestión de Botica", { align: "center" });

    doc.moveDown(0.5);
    doc.fontSize(9).fillColor("#000")
      .text(`ID Venta: ${venta._id}`)
      .text(`Cajero: ${venta.cajero}`)
      .text(`Fecha: ${venta.fechaVenta.toLocaleString()}`)
      .text(`Método de Pago: ${venta.metodoPago}`);

    doc.moveDown(0.5);
    doc.strokeColor("#00796b").lineWidth(1).moveTo(20, doc.y).lineTo(280, doc.y).stroke();
    doc.moveDown(0.3);

    doc.fontSize(9).fillColor("#000")
      .text("Producto", 20, doc.y, { continued: true });
    doc.text("Cant", 140, doc.y, { width: 40, align: "right", continued: true });
    doc.text("P.Unit", 180, doc.y, { width: 50, align: "right", continued: true });
    doc.text("Subtotal", 240, doc.y, { width: 50, align: "right" });

    doc.moveDown(0.2);
    doc.strokeColor("#004d40").lineWidth(0.5).moveTo(20, doc.y).lineTo(280, doc.y).stroke();
    doc.moveDown(0.3);

    venta.productos.forEach(item => {
      const name = `${item.producto.name} (${item.producto.sku})`;
      doc.text(name, 20, doc.y, { width: 120 });
      doc.text(item.cantidad.toString(), 140, doc.y, { width: 40, align: "right", continued: true });
      doc.text(`S/. ${item.precioUnitario.toFixed(2)}`, 180, doc.y, { width: 50, align: "right", continued: true });
      doc.text(`S/. ${item.subtotal.toFixed(2)}`, 240, doc.y, { width: 50, align: "right" });
      doc.moveDown(0.2);
    });

    doc.moveDown(0.2);
    doc.strokeColor("#00796b").lineWidth(1).moveTo(20, doc.y).lineTo(280, doc.y).stroke();
    doc.moveDown(0.3);

    doc.fontSize(12).fillColor("#1b5e20")
      .text(`TOTAL: S/. ${venta.total.toFixed(2)}`, { align: "right" });

    doc.moveDown(0.5);
    doc.dash(3, { space: 2 })
      .strokeColor("#999")
      .lineWidth(0.5)
      .moveTo(20, doc.y)
      .lineTo(280, doc.y)
      .stroke();
    doc.undash();

    doc.moveDown(0.5);
    doc.fontSize(7).fillColor("#555").text(
      "Gracias por su compra ✅\nPresentar este voucher para cambios o consultas\nNovaSalud • Calle Ejemplo 123 • Tel: (01) 234-567 • Lima, Perú",
      20,
      doc.y,
      { align: "center" }
    );

    doc.end();

  } catch (err) {
    console.error("❌ Error generando PDF:", err.message);
    res.status(500).send("Error generando PDF de la venta");
  }
});


app.post("/admin/cajeros", verifyToken, isAdmin, async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password)
      return res.status(400).json({ message: "Usuario y contraseña son requeridos" });

    const existing = await User.findOne({ username });
    if (existing)
      return res.status(400).json({ message: "El cajero ya existe" });

    const salt = await bcrypt.genSalt(10);
    const password_hash = await bcrypt.hash(password, salt);

    const newCajero = new User({ username, password_hash, role: "seller" });
    await newCajero.save();

    res.status(201).json({
      message: "✅ Cajero creado correctamente",
      cajero: { username: newCajero.username },
    });
  } catch (err) {
    console.error("❌ Error al crear cajero:", err.message);
    res.status(500).json({ message: "Error interno al crear cajero" });
  }
});


app.get("/ventas-hoy/pdf", verifyToken, isAdmin, async (req, res) => {
  try {
    const hoy = new Date();
    hoy.setHours(0, 0, 0, 0);
    const manana = new Date(hoy);
    manana.setDate(hoy.getDate() + 1);

    const ventasHoy = await Sale.find({ fechaVenta: { $gte: hoy, $lt: manana } })
      .populate("productos.producto", "name sku price")
      .sort({ fechaVenta: -1 });

    if (!ventasHoy || ventasHoy.length === 0) {
      return res.status(404).send("No hay ventas registradas hoy.");
    }

    const doc = new PDFDocument({ margin: 40, size: "A4" });

    res.setHeader(
      "Content-Disposition",
      `attachment; filename=ventas-${hoy.toISOString().slice(0, 10)}.pdf`
    );
    res.setHeader("Content-Type", "application/pdf");

    doc.pipe(res);

    doc
      .fontSize(20)
      .fillColor("#2e7d32")
  .text(`Ventas del día: ${hoy.toLocaleDateString("es-PE")}`, {
        align: "center",
      });
    doc.moveDown(1);

    ventasHoy.forEach((venta, index) => {
      doc
        .fontSize(14)
        .fillColor("#000")
        .text(`Venta #${index + 1}`, { underline: true });
      doc
        .fontSize(12)
        .fillColor("#555")
        .text(`Cajero: ${venta.cajero} | Total: S/ ${venta.total.toFixed(2)}`);
      doc.moveDown(0.3);

      venta.productos.forEach(item => {
        doc
          .fontSize(12)
          .fillColor("#000")
          .list([
            `Producto: ${item.producto.name}`,
            `SKU: ${item.producto.sku}`,
            `Cantidad: ${item.cantidad}`,
            `Precio Unitario: S/ ${item.precioUnitario.toFixed(2)}`,
            `Subtotal: S/ ${item.subtotal.toFixed(2)}`,
          ], { bulletIndent: 10 });
        doc.moveDown(0.3);
      });

      doc.moveDown(0.8);
      doc.strokeColor("#43a047").lineWidth(1).moveTo(doc.x, doc.y).lineTo(550, doc.y).stroke();
      doc.moveDown(0.8);
    });

    doc
      .fontSize(10)
      .fillColor("#999")
      .text(`Reporte generado automáticamente por NovaSalud`, {
        align: "center",
        valign: "bottom",
      });

    doc.end();
  } catch (err) {
    console.error("❌ Error al generar PDF:", err.message);
    res.status(500).send("No se pudo generar el PDF de ventas de hoy.");
  }
});


app.get("/ventas-hoy", verifyToken, isAdmin, async (req, res) => {
  try {
    const hoy = new Date();
    hoy.setHours(0, 0, 0, 0);
    const manana = new Date(hoy);
    manana.setDate(hoy.getDate() + 1);

    const ventasHoy = await Sale.find({ fechaVenta: { $gte: hoy, $lt: manana } })
      .populate("productos.producto", "name sku price")
      .sort({ fechaVenta: -1 });

    const fecha = hoy.toLocaleDateString("es-PE", { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' });

    res.render("ventasHoy", { user: req.user, ventasHoy, fecha });
  } catch (err) {
    console.error("❌ Error al obtener ventas del día:", err.message);
    res.status(500).send("Error al cargar las ventas de hoy");
  }
});


app.get("/ventas", verifyToken, isAdmin, async (req, res) => {
  try {
    const ventas = await Sale.find()
      .populate("productos.producto", "name price sku")
      .sort({ fechaVenta: -1 });
    res.json(ventas);
  } catch (err) {
    console.error("❌ Error al obtener ventas:", err.message);
    res.status(500).json({ error: "Error al obtener las ventas" });
  }
});


app.get("/dashboard", verifyToken, isAdmin, async (req, res) => {
  try {
    const products = await Product.find().sort("name");
    const alerts = products.filter(p => p.stock <= p.min_stock);
    res.render("dashboard", { user: req.user, products, alerts });
  } catch (err) {
    console.error("❌ Error cargando dashboard:", err.message);
    res.status(500).send("Error al cargar dashboard");
  }
});


app.post("/admin/productos", verifyToken, isAdmin, async (req, res) => {
  try {
    const { name, sku, price, stock, min_stock } = req.body;
    const existing = await Product.findOne({ sku });
    if (existing)
      return res.status(400).json({ message: "⚠️ El SKU ya está registrado" });

    const product = new Product({ name, sku, price, stock, min_stock });
    await product.save();

    res.json({ message: "✅ Producto agregado correctamente", product });
  } catch (err) {
    console.error("❌ Error creando producto:", err.message);
    res.status(500).json({ error: err.message });
  }
});


app.post("/admin/update-stock", verifyToken, isAdmin, async (req, res) => {
  try {
    const { sku, cantidad } = req.body;
    const product = await Product.findOne({ sku });
    if (!product) return res.status(404).json({ message: "Producto no encontrado" });

    product.stock += cantidad;
    await product.save();

    res.json({ message: "✅ Stock actualizado correctamente", newStock: product.stock });
  } catch (err) {
    console.error("❌ Error al actualizar stock:", err.message);
    res.status(500).json({ error: "Error al actualizar stock" });
  }
});

app.get("/logout", (req, res) => {
  res.clearCookie("accessToken");
  res.clearCookie("refreshToken");
  res.clearCookie("verifyToken");  

  res.redirect("/login");
});


app.use((req, res) => res.status(404).send("❌ Ruta no encontrada"));


app.listen(PORT, () => console.log(`✅ Servidor corriendo en http://localhost:${PORT}`));
console.log("NovaSalud App cargada correctamente ✅");
