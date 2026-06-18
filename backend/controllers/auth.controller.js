import asyncHandler from "express-async-handler";
import ResponseError from "../types/ResponseError.js";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import Auths from "../models/auth.model.js";
import User from "../models/user.model.js";
import nodemailer from "nodemailer";

// ---------------- LOGIN -----------------
export const login = asyncHandler(async (req, res) => {
  const { email, password } = req.body;

  const auth = await Auths.findOne({
    $or: [{ email }, { username: email }],
  });
  if (!auth) throw new ResponseError("User does not exist", 401);

  const isPasswordValid = await bcrypt.compare(password, auth.password);
  if (!isPasswordValid) throw new ResponseError("Invalid credentials", 401);

  const user = await User.findOne({ auth: auth._id });
  if (!user) throw new ResponseError("User not found", 404);

  const token = jwt.sign(
    { authId: auth._id, userId: user._id },
    process.env.JWT_SECRET,
    { expiresIn: "1h" }
  );

  res.cookie("token", token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production", // cookies secure only in production
  });

  res.json({ success: true, message: "Login successful", data: token });
});

// ---------------- LOGOUT ----------------
export const logout = asyncHandler(async (req, res) => {
  res.clearCookie("token", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
  });
  res.json({ success: true, message: "Logout successful" });
});

// ---------------- REGISTER ----------------
export const register = asyncHandler(async (req, res) => {
  const { email, username, password } = req.body;

  if (!email || !username || !password) {
    throw new ResponseError("All fields are required", 400);
  }

  const existingUser = await Auths.findOne({
    $or: [{ email }, { username }],
  });
  if (existingUser) {
    throw new ResponseError("User already exists", 409);
  }

  // hash password before storing in token
  const hashedPassword = await bcrypt.hash(password, 10);

  // short-lived token for verification
  const token = jwt.sign(
    { email, username, password: hashedPassword },
    process.env.JWT_SECRET,
    { expiresIn: "5m" }
  );

  const verificationLink = `http://localhost:8080/api/v1/auth/verify-email?token=${token}`;

  // Gmail transporter
  const transporter = nodemailer.createTransport({
    service: "gmail",
    auth: {
      user: process.env.EMAIL,
      pass: process.env.EMAIL_PASS,
    },
  });

  await transporter.sendMail({
    from: process.env.EMAIL,
    to: email,
    subject: "Verify your email",
    html: `<p>Click the link to verify your account:</p>
           <a href="${verificationLink}">${verificationLink}</a>`,
  });

  res.status(200).json({ success: true, message: "Verification email sent" });
});

// ---------------- VERIFY EMAIL ----------------
export const verifyEmail = asyncHandler(async (req, res) => {
  const { token } = req.query;

  if (!token) {
    return res.redirect("http://localhost:5173/verify-failed");
  }

  let decoded;
  try {
    decoded = jwt.verify(token, process.env.JWT_SECRET);
  } catch (err) {
    return res.redirect("http://localhost:5173/verify-failed?reason=invalid-token");
  }

  const { email, username, password } = decoded;

  // check if already verified
  const existingUser = await Auths.findOne({ email });
  if (existingUser) {
    return res.redirect("http://localhost:5173/verify-failed?reason=already-verified");
  }

  const newUser = await Auths.create({
    email,
    username,
    password, // already hashed
  });

  const user = await User.create({
    auth: newUser._id,
    name: username,
    totalSplitAmount: 0,
    pendingOwnedAmount: 0,
    pendingOwedAmount: 0,
  });

  if (!newUser || !user) {
    return res.redirect("http://localhost:5173/verify-failed?reason=server-error");
  }

  // ✅ success
  return res.redirect("http://localhost:5173/verify-success");
});
