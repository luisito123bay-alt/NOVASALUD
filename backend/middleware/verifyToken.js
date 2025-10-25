import jwt from "jsonwebtoken";
import { decrypt } from "./cryptoUtils.js"; 

const JWT_SECRET = process.env.JWT_SECRET || "supersecreto";

export function verifyToken(req, res, next) {
  try {
    const encryptedToken = req.headers.authorization?.split(" ")[1] || req.cookies?.accessToken || req.query.token;

    if (!encryptedToken) {
      req.user = null;
      return next();
    }

    const token = decrypt(encryptedToken); 
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    console.warn("⚠️ Token inválido o expirado:", err.message);
    req.user = null;
    next();
  }
}

export function requireToken(req, res, next) {
  try {
    const encryptedToken = req.headers.authorization?.split(" ")[1] || req.cookies?.accessToken || req.query.token;

    if (!encryptedToken)
      return res.status(401).json({ message: "Token requerido" });

    const token = decrypt(encryptedToken); 
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch {
    return res.status(401).json({ message: "Token inválido o expirado" });
  }
}
