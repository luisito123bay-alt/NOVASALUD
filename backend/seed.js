import bcrypt from "bcryptjs";
import dotenv from "dotenv";
import mongoose from "mongoose";
import User from "./models/User.js";
import Product from "./models/Product.js";

dotenv.config();

await mongoose.connect(process.env.MONGO_URI);

await User.deleteMany();
await Product.deleteMany();

const adminPass = bcrypt.hashSync("admin123", 10);
const sellerPass = bcrypt.hashSync("vendedor123", 10);

await User.insertMany([
  { username: "admin", password_hash: adminPass, role: "admin" },
  { username: "vendedor", password_hash: sellerPass, role: "seller" }
]);

await Product.insertMany([
  { name: "Paracetamol 500mg", sku: "PARA500", price: 1.5, stock: 120, min_stock: 20 },
  { name: "Ibuprofeno 400mg", sku: "IBU400", price: 2.2, stock: 80, min_stock: 15 },
  { name: "Vitamina C 1g", sku: "VITC1000", price: 3.0, stock: 40, min_stock: 10 },
  { name: "Mascarillas x50", sku: "MASK50", price: 8.0, stock: 10, min_stock: 12 }
]);

console.log("🌱 Datos iniciales cargados en MongoDB.");
mongoose.connection.close();
