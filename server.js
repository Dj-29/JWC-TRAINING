const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const app = express();
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const JWT_SECRET = "1K^6ovENgl6w'Vw9^6hrl:?oI$X87<.MtVFI?)(2";
const saltRounds = 10;

app.use(express.json());
app.use(cors());

const PORT = 3000;

const UserSchema = new mongoose.Schema({
  username: {
    type: String,
    required: [true, "Username is required"],
    unique: true,
    trim: true,
  },

  password: {
    type: String,
    required: [true, "Password is required"],
    minLength: 6,
  },
});

const User = mongoose.model("User", UserSchema);

const authenticate = async (req, res, next) => {
  const authHeader = req.headers.authorization;
  console.log(authHeader);

  const token = authHeader && authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).json({ message: "token missing" });
  }

  jwt.verify(token, JWT_SECRET, (err, payload) => {
    if (err) {
      return res.status(401).json({ message: "invalid token" });
    }

    req.user = payload;
  });
  next();
};

app.post("/users", async (req, res) => {
  try {
    const { username, password } = req.body;
    const hashedPassword = await bcrypt.hash(password, saltRounds);

    const newUser = new User({
      username: username,
      password: hashedPassword,
    });

    await newUser.save();
    res.status(201).json({ status: "success", userCreated: 1, data: newUser });
    console.log("User created successfully");
  } catch (e) {
    res.status(400).json(e);
  }
});

// login
app.post("/login", async (req, res) => {
  try {
    const { username, password } = req.body;
    const user = await User.findOne({ username: username });
    if (!user) {
      return res.status(400).send("none");
    }

    const isMatch = await bcrypt.compare(password, user.password);

    if (isMatch) {
      const payload = {
        id: user._id,
        username: user.username,
      };

      const token = jwt.sign(payload, JWT_SECRET, { expiresIn: "1h" });
      console.log(token);
      res.status(200).json({
        message: "login done",
        token: token,
      });
    } else {
      res.status(401).send("invalid password");
    }
  } catch (e) {
    console.log(e);
  }
});

app.get("/users/profile", authenticate, (req, res) => {
  console.log("hello");
  res.json({ user: req.user });
});

const connectDB = async () => {
  try {
    await mongoose.connect("mongodb://localhost:27017/JWTdj");
  } catch (e) {
    console.log(e);
    process.exit(1);
  }
};

connectDB();
app.listen(PORT, () => console.log("Server is running on port:", PORT));
