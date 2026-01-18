import type { Request, Response } from "express";
import User from "../models/user.js";
import jwt from "jsonwebtoken";
import bcrypt from "bcrypt";
import {
  ApiError,
  asyncHandler,
  errorHandler,
} from "../middleware/errorHandler.js";

interface TokenPayload {
  userId: string;
  iat?: number;
  exp?: number;
}

interface RegisterBody {
  username: string;
  password: string;
}

interface LoginBody {
  username: string;
  password: string;
}

const SALT_ROUNDS = 12;
const ACCESS_TOKEN_EXPIRY = "15m";
const REFRESH_TOKEN_EXPIRY = "7d";
const REFRESH_TOKEN_MAX_AGE = 7 * 24 * 60 * 60 * 1000;

export const validateEnvVars = (): void => {
  const required = ["ACCESS_TOKEN_SECRET", "REFRESH_TOKEN_SECRET"];
  const missing = required.filter((key) => !process.env[key]);

  if (missing.length > 0) {
    throw new Error(
      `Missing required environment variables: ${missing.join(", ")}`
    );
  }
};

const generateTokens = (
  userId: string
): { accessToken: string; refreshToken: string } => {
  const accessToken = jwt.sign(
    { userId } as TokenPayload,
    process.env.ACCESS_TOKEN_SECRET as string,
    { expiresIn: ACCESS_TOKEN_EXPIRY }
  );

  const refreshToken = jwt.sign(
    { userId } as TokenPayload,
    process.env.REFRESH_TOKEN_SECRET as string,
    { expiresIn: REFRESH_TOKEN_EXPIRY }
  );

  return { accessToken, refreshToken };
};

const setRefreshTokenCookie = (res: Response, refreshToken: string): void => {
  res.cookie("refreshToken", refreshToken, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: REFRESH_TOKEN_MAX_AGE,
    path: "/",
  });
};

export const registers = async (
  req: Request<object, object, RegisterBody>,
  res: Response
): Promise<void> => {
  try {
    const { username, password } = req.body;

    if (!username?.trim() || !password) {
      res.status(400).json({
        success: false,
        message: "Username and password are required",
      });
      return;
    }

    if (password.length < 6) {
      res.status(400).json({
        success: false,
        message: "Password must be at least 6 characters",
      });
      return;
    }

    const existingUser = await User.findOne({
      username: { $regex: new RegExp(`^${username}$`, "i") },
    });

    if (existingUser) {
      res.status(409).json({
        success: false,
        message: "Username already exists",
      });
      return;
    }

    const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);

    const newUser = new User({
      username: username.trim(),
      password: hashedPassword,
    });

    const { accessToken, refreshToken } = generateTokens(
      newUser._id.toString()
    );

    newUser.refreshToken = refreshToken;
    await newUser.save();

    setRefreshTokenCookie(res, refreshToken);

    res.status(201).json({
      success: true,
      message: "User registered successfully",
      data: {
        accessToken,
        user: {
          id: newUser._id,
          username: newUser.username,
        },
      },
    });
  } catch (error) {
    console.error("Register error:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error",
    });
  }
};

export const login = async (
  req: Request<object, object, LoginBody>,
  res: Response
): Promise<void> => {
  try {
    const { username, password } = req.body;

    if (!username?.trim() || !password) {
      res.status(400).json({
        success: false,
        message: "Username and password are required",
      });
      return;
    }

    const user = await User.findOne({ username: username.trim() });
    if (!user) {
      res.status(401).json({
        success: false,
        message: "Invalid credentials",
      });
      return;
    }

    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      res.status(401).json({
        success: false,
        message: "Invalid credentials",
      });
      return;
    }

    const { accessToken, refreshToken } = generateTokens(user._id.toString());

    user.refreshToken = refreshToken;
    await user.save();

    setRefreshTokenCookie(res, refreshToken);

    res.status(200).json({
      success: true,
      data: {
        accessToken,
        user: {
          id: user._id,
          username: user.username,
        },
      },
    });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error",
    });
  }
};

export const refreshs = async (req: Request, res: Response): Promise<void> => {
  try {
    const { refreshToken } = req.cookies;

    if (!refreshToken) {
      res.status(401).json({
        success: false,
        message: "Refresh token not found",
      });
      return;
    }

    let decoded: TokenPayload;
    try {
      decoded = jwt.verify(
        refreshToken,
        process.env.REFRESH_TOKEN_SECRET as string
      ) as TokenPayload;
    } catch {
      res.status(403).json({
        success: false,
        message: "Invalid or expired refresh token",
      });
      return;
    }

    const user = await User.findById(decoded.userId);
    if (!user || user.refreshToken !== refreshToken) {
      res.status(403).json({
        success: false,
        message: "Invalid refresh token",
      });
      return;
    }

    const tokens = generateTokens(user._id.toString());

    user.refreshToken = tokens.refreshToken;
    await user.save();

    setRefreshTokenCookie(res, tokens.refreshToken);

    res.status(200).json({
      success: true,
      data: {
        accessToken: tokens.accessToken,
      },
    });
  } catch (error) {
    console.error("Refresh error:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error",
    });
  }
};

export const logout = async (req: Request, res: Response): Promise<void> => {
  try {
    const { refreshToken } = req.cookies;

    if (refreshToken) {
      await User.findOneAndUpdate({ refreshToken }, { refreshToken: null });
    }

    res.clearCookie("refreshToken", {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      path: "/",
    });

    res.status(200).json({
      success: true,
      message: "Logged out successfully",
    });
  } catch (error) {
    console.error("Logout error:", error);
    res.status(500).json({
      success: false,
      message: "Internal server error",
    });
  }
};

export const register = asyncHandler(
  async (
    req: Request<object, object, RegisterBody>,
    res: Response
  ): Promise<void> => {
    const { username, password } = req.body;

    if (!username?.trim() || !password) {
      throw ApiError.badRequest("Username and password are required");
    }
    if (username.length < 3 || username.length > 20) {
      throw ApiError.badRequest(
        "Username must be at least 3 characters and at most 20 characters"
      );
    }
    if (password.length < 6 || password.length > 20) {
      throw ApiError.badRequest(
        "Password must be at least 6 characters and at most 20 characters"
      );
    }

    const existingUser = await User.findOne({ username: username.trim() });

    if (existingUser) {
      throw ApiError.badRequest("Username already exists");
    }

    const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);

    const newUser = new User({
      username: username.trim(),
      password: hashedPassword,
    });

    const { accessToken, refreshToken } = generateTokens(
      newUser._id.toString()
    );

    newUser.refreshToken = refreshToken;
    await newUser.save();

    setRefreshTokenCookie(res, refreshToken);

    res.status(201).json({
      success: true,
      message: "User registered successfully",
      data: {
        accessToken,
        user: {
          id: newUser._id,
          username: newUser.username,
        },
      },
    });
  }
);

export const refresh = asyncHandler(
  async (req: Request, res: Response): Promise<void> => {
    const { refreshToken } = req.cookies;

    if (!refreshToken) {
      throw ApiError.unauthorized("Refresh token not found");
    }

    let decoded: TokenPayload;

    decoded = jwt.verify(
      refreshToken,
      process.env.REFRESH_TOKEN_SECRET as string
    ) as TokenPayload;

    const user = await User.findById(decoded.userId);
    if (!user || user.refreshToken !== refreshToken) {
      throw ApiError.unauthorized("Invalid refresh token");
    }

    const token = generateTokens(user._id.toString());
    user.refreshToken = token.refreshToken;
    await user.save();

    setRefreshTokenCookie(res, token.refreshToken);

    res.status(200).json({
      success: true,
      message: "Refresh token generated successfully",
      data: {
        accessToken: token.accessToken,
      },
    });
  }
);
