import dotenv from "dotenv";
dotenv.config();

import rateLimit from "express-rate-limit";
import express from "express";
const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 150,
    message: "You have reached the request limit, please try again later.",
  })
);

import validator from "validator";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

import { PrismaClient } from "./generated/prisma/index.js";
const prisma = new PrismaClient();

function verifyToken(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction
) {
  const token = req.headers["authorization"];
  if (!token) return res.status(401).json({ error: "Token not found" });
  jwt.verify(token, process.env.JWT_SECRET!, (err, user) => {
    if (err) return res.status(403).json({ error: "Token invalid" });
    req.user = user;
    next();
  });
}

app.get("/", verifyToken, async (_, res) => {
  const user = await prisma.users.findMany();
  res.json(user);
});

app.post(
  "/register",
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 5,
    message: "You have reached the request limit, please try again later.",
  }),
  async (req, res) => {
    const data: { email: string; name: string; password: string } =
      req.body as {
        email: string;
        name: string;
        password: string;
      };
    const dataUser = prisma.users;
    if (await dataUser.findUnique({ where: { email: data.email } }))
      return res.status(400).json({ error: "the email already exists" });
    if (await dataUser.findUnique({ where: { name: data.name } }))
      return res.status(400).json({ error: "the name already exists" });
    if (!validator.isEmail(data.email))
      return res.status(400).json({ error: "invalid email" });
    if (!validator.isLength(data.name, { min: 4, max: 8 }))
      return res
        .status(400)
        .json({ error: "name must be between 4 and 8 characters long" });
    if (!validator.isAlphanumeric(data.password))
      return res
        .status(400)
        .json({ error: "password must only include numbers and letters" });
    if (!validator.isLength(data.password, { min: 8, max: 16 }))
      return res
        .status(400)
        .json({ error: "password must be between 8 and 16 characters long" });
    const user = await dataUser.create({
      data: {
        email: data.email,
        name: data.name,
        password: await bcrypt.hash(data.password, 10),
      },
    });
    res.status(200).json({
      message: "successfully registered user",
      userName: user.name,
    });
  }
);

app.post(
  "/login",
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 5,
    message: "You have reached the request limit, please try again later.",
  }),
  async (req, res) => {
    const data: { email: string; password: string } = req.body as {
      email: string;
      password: string;
    };
    const user = await prisma.users.findUnique({
      where: { email: data.email },
    });
    if (!user) return res.status(400).json({ error: "user not found" });
    const userPassword: boolean = await bcrypt.compare(
      data.password,
      user!.password
    );
    if (!userPassword)
      return res.status(400).json({ error: "invalid password" });
    const token: string = jwt.sign(
      { name: user.name, email: user.email },
      process.env.JWT_SECRET!,
      {
        expiresIn: "15m",
      }
    );
    res.status(200).json({
      message: "user successfully logged in",
      userName: user?.name,
      userEmail: user?.email,
      token,
    });
  }
);

app.listen(3000);
