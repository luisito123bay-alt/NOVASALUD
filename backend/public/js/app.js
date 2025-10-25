console.log("Nova Salud App cargada correctamente ✅");

import express from "express";
import cookieParser from "cookie-parser";
import authRoutes from "./routes/auth.js"; 

const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true })); 
app.use(cookieParser());

app.use("/", authRoutes);



export default app; 
