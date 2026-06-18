import express from "express";
import { config } from "dotenv";
import errorHandler from "./utils/errorHandler.js";
import connectDB from "./config/db.js";
import cors from "cors";
import authRoute from "./routes/auth.route.js";
import userRoute from "./routes/user.route.js";
import splitRoute from "./routes/split.route.js";

config(); // load .env first

const app = express();

// Connect Database first
connectDB();

app.use(cors({
  origin: "http://localhost:5174",
  credentials: true,
}));

app.use(express.json());

// Routes
app.use("/api/v1/auth", authRoute);
app.use("/api/v1/user", userRoute);
app.use("/api/v1/split", splitRoute);

// Error handler should be last
app.use(errorHandler);

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`🚀 Server is running on port ${PORT}`);
});
