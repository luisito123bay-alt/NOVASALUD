
import jwt from "jsonwebtoken";


export const authMiddleware = (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      if (req.xhr || req.headers.accept?.includes("application/json")) {
        return res.status(401).json({ message: "Token requerido" });
      }
      return res.redirect("/login");
    }

    const token = authHeader.split(" ")[1];
    const decoded = jwt.verify(token, process.env.JWT_SECRET || "supersecreto");
    req.user = decoded;
    next();
  } catch (error) {
    console.error("❌ Error en autenticación:", error.message);

    if (error.name === "TokenExpiredError") {
      return res.status(401).json({ message: "Token expirado, por favor re-login" });
    }

    if (req.xhr || req.headers.accept?.includes("application/json")) {
      return res.status(401).json({ message: "Token inválido" });
    } else {
      return res.redirect("/login");
    }
  }
};


export const isAdmin = (req, res, next) => {
  if (!req.user) return res.redirect("/login");
  if (req.user.role !== "admin")
    return res.status(403).send("🚫 Solo administradores");
  next();
};


export const isSeller = (req, res, next) => {
  if (!req.user) return res.redirect("/login");
  if (req.user.role !== "seller")
    return res.status(403).send("🚫 Solo cajeros");
  next();
};


export const generateAccessToken = (user) => {
  return jwt.sign(
    { id: user._id, username: user.username, role: user.role },
    process.env.JWT_SECRET || "supersecreto",
    { expiresIn: process.env.ACCESS_TOKEN_LIFETIME || "20m" } // 20 minutos
  );
};


export const generateRefreshToken = (user) => {
  return jwt.sign(
    { id: user._id, username: user.username, role: user.role },
    process.env.REFRESH_TOKEN_SECRET || "refreshSuperSecreto",
    { expiresIn: process.env.REFRESH_TOKEN_LIFETIME || "7d" } // 7 días
  );
};
