const { validationResult } = require('express-validator');
const jwt = require('jsonwebtoken');
const User = require('../models/User');
const WatchProgress = require('../models/WatchProgress');
const BlacklistedToken = require('../models/BlacklistedToken');
const Session = require('../models/Session');
const { optimizeAvatar, optimizeAvatarToBuffer, base64ToBuffer, validateImage } = require('../utils/avatarOptimizer');
const { uploadAvatar, deleteAvatar, isR2Configured } = require('../services/r2Service');
const authService = require('../services/authService');
const PasswordResetToken = require('../models/PasswordResetToken');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const mongoose = require('mongoose');
const { encodeId, decodeId } = require('../utils/hashids');
const { generateUniqueUsername, validateUsername } = require('../utils/usernameHelper');

// Middleware to validate request
const validateRequest = (req, res, next) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }
    next();
};

const rateLimitMiddleware = (req, res, next) => {
    authService.consumeRateLimit(req.ip)
        .then(() => next())
        .catch(() => {
            res.status(429).json({ message: 'Too many requests. Please try again later.' });
        });
};

const createSessionAndSendResponse = async (user, res, statusCode = 200, req) => {
    const sessionId = new (require('mongoose').Types.ObjectId)();

    // Create JWT token
    const token = authService.createToken(user._id, sessionId);

    // Set HttpOnly access token cookie (7 days)
    res.cookie('token', token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        path: '/',
        maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
    });

    const refreshToken = crypto.randomBytes(40).toString('hex');
    const userAgent = req.headers['user-agent'] || '';
    const device = authService.parseUserAgent(userAgent);
    const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || req.ip || '';
    const location = await authService.getLocationFromIP(ip);
    const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000); // 30 days

    await Session.create({
        _id: sessionId,
        userId: user._id,
        refreshToken,
        userAgent,
        device,
        ip,
        location,
        expiresAt
    });

    // Set HttpOnly refresh token cookie (30 days)
    // path: '/' để Safari tương thích tốt với Vercel rewrite proxy
    res.cookie('refreshToken', refreshToken, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        path: '/',
        maxAge: 30 * 24 * 60 * 60 * 1000 // 30 days
    });

    return res.status(statusCode).json({
        token,
        user: authService.formatUserResponse(user)
    });
};

// ======= Forgot password / Reset password =======

const forgotPassword = async (req, res) => {
    try {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ message: 'Invalid email address' });
        }

        const rawEmail = req.body.email;
        const email = typeof rawEmail === 'string' ? rawEmail.toLowerCase().trim() : '';
        const ipAddress = req.ip || req.headers['x-forwarded-for'] || '';

        if (!email) {
            return res.status(400).json({ message: 'Invalid email address' });
        }

        // Rate limit: max 3 reset requests per hour per email
        const oneHourAgo = new Date(Date.now() - 60 * 60 * 1000);
        const requestCount = await PasswordResetToken.countDocuments({
            email,
            createdAt: { $gte: oneHourAgo },
        });

        if (requestCount >= 3) {
            return res.status(429).json({ message: 'Please wait before trying again' });
        }

        // Look up user with email auth type
        const user = await User.findOne({
            email,
            $or: [
                { authType: 'email' },
                { authType: { $exists: false } }, // legacy
            ],
        });

        // Always create a token document for consistent timing and rate limit,
        // but only link to a user if one exists and uses email auth.
        const token = crypto.randomBytes(32).toString('hex');
        const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
        const expiresAt = new Date(Date.now() + 10 * 60 * 1000); // 10 minutes

        await PasswordResetToken.create({
            user: user ? user._id : null,
            email,
            tokenHash,
            expiresAt,
            ipAddress: String(ipAddress),
        });

        if (user && (user.authType === 'email' || !user.authType)) {
            const resetUrl = `${process.env.CLIENT_URL || 'http://localhost:3000'}/reset-password?token=${token}&email=${encodeURIComponent(email)}`;
            await authService.sendPasswordResetEmail(user.email, user.name || user.email, resetUrl);
        }

        // Always respond with generic message to avoid email enumeration
        return res.json({
            message: 'If email exists, reset link has been sent',
        });
    } catch (error) {
        console.error('Forgot password error:', error);
        return res.status(500).json({ message: 'Server error' });
    }
};

const resetPassword = async (req, res) => {
    try {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ message: 'Invalid request' });
        }

        const { email: rawEmail, token, newPassword, confirmPassword } = req.body;
        const email = typeof rawEmail === 'string' ? rawEmail.toLowerCase().trim() : '';

        if (!email) {
            return res.status(400).json({ message: 'Invalid email address' });
        }

        if (newPassword !== confirmPassword) {
            return res.status(400).json({ message: 'Password confirmation does not match' });
        }

        // Password complexity: at least 8 chars, upper, lower, digit, special
        const hasMinLength = newPassword.length >= 8;
        const hasUpper = /[A-Z]/.test(newPassword);
        const hasLower = /[a-z]/.test(newPassword);
        const hasDigit = /[0-9]/.test(newPassword);
        const hasSpecial = /[!@#$%^&*(),.?":{}|<>]/.test(newPassword);

        if (!(hasMinLength && hasUpper && hasLower && hasDigit && hasSpecial)) {
            return res.status(400).json({ message: 'Password does not meet complexity requirements' });
        }

        const tokenHash = crypto.createHash('sha256').update(String(token)).digest('hex');
        const resetRecord = await PasswordResetToken.findOne({ email, tokenHash });

        if (!resetRecord) {
            return res.status(400).json({ message: 'Link is invalid or expired. Please try again.' });
        }

        const now = new Date();

        if (resetRecord.usedAt) {
            return res.status(400).json({ message: 'Link has already been used.' });
        }

        if (resetRecord.expiresAt <= now) {
            return res.status(400).json({ message: 'Link is invalid or expired. Please try again.' });
        }

        if (resetRecord.attempts >= 5) {
            return res.status(400).json({ message: 'Too many attempts. Please request a new link.' });
        }

        // Load user
        const user = await User.findOne({
            _id: resetRecord.user,
            email,
            $or: [
                { authType: 'email' },
                { authType: { $exists: false } },
            ],
        });

        if (!user) {
            // Increment attempts to prevent brute forcing tokens
            resetRecord.attempts += 1;
            await resetRecord.save();
            return res.status(400).json({ message: 'Link is invalid or expired. Please try again.' });
        }

        // Check new password is not same as old
        if (user.password) {
            const isSame = await bcrypt.compare(newPassword, user.password);
            if (isSame) {
                return res.status(400).json({ message: 'New password must be different from the old password.' });
            }
        }

        // Update password (pre-save hook will hash and update passwordChangedAt)
        user.password = newPassword;
        await user.save();

        resetRecord.usedAt = now;
        await resetRecord.save();

        // Optionally, notify user by email that password was changed
        // Reuse password reset email channel with a short notice
        try {
            await authService.sendPasswordResetEmail(
                user.email,
                user.name || user.email,
                `${process.env.CLIENT_URL || 'http://localhost:3000'}/login`
            );
        } catch {
            // Non-fatal if notification email fails
        }

        return res.json({ message: 'Password reset successfully' });
    } catch (error) {
        console.error('Reset password error:', error);
        return res.status(500).json({ message: 'Server error' });
    }
};

// Validate reset password token without changing password (for UX on reset page)
const checkResetToken = async (req, res) => {
    try {
        const { email: rawEmail, token } = req.query;
        const email = typeof rawEmail === 'string' ? rawEmail.toLowerCase().trim() : '';

        if (!email || !token || typeof token !== 'string') {
            return res.status(400).json({ message: 'Link is invalid or expired.' });
        }

        const tokenHash = crypto.createHash('sha256').update(String(token)).digest('hex');
        const resetRecord = await PasswordResetToken.findOne({ email, tokenHash });

        if (!resetRecord) {
            return res.status(400).json({ message: 'Link is invalid or expired. Please try again.' });
        }

        const now = new Date();

        if (resetRecord.usedAt) {
            return res.status(400).json({ message: 'Link has already been used.' });
        }

        if (resetRecord.expiresAt <= now) {
            return res.status(400).json({ message: 'Link is invalid or expired. Please try again.' });
        }

        if (resetRecord.attempts >= 5) {
            return res.status(400).json({ message: 'Too many attempts. Please request a new link.' });
        }

        return res.json({ valid: true });
    } catch (error) {
        console.error('Check reset token error:', error);
        return res.status(500).json({ message: 'Server error' });
    }
};

// Profanity word list (Vietnamese + English)
const BANNED_WORDS = [
    // Vietnamese
    'cặc', 'cac', 'lồn', 'lon', 'địt', 'dit', 'đụ', 'du', 'đéo', 'deo',
    'đồ chó', 'thằng chó', 'con chó', 'con đĩ', 'đĩ',
    'mẹ mày', 'má mày', 'bố mày', 'cứt',
    'dâm', 'ngu', 'đần', 'khốn nạn', 'khốn', 'chết mẹ', 'chết cha',
    'đồ ngu', 'thằng ngu', 'con ngu', 'vãi',
    'đồ khốn', 'thằng khốn', 'con khốn', 'đồ điên', 'thằng điên',
    'đồ chết', 'đồ rác', 'rác rưởi', 'súc vật', 'đồ súc vật',
    'chó má', 'đồ phản', 'phản bội', 'lừa đảo', 'đồ lừa',
    'dmm', 'dcm', 'vcl', 'vkl', 'vlone', 'clgt', 'cmnr', 'wtf',
    'dm', 'đm', 'cc', 'cl', 'ml', 'cmm',
    // English
    'fuck', 'shit', 'bitch', 'asshole', 'bastard', 'damn',
    'dick', 'pussy', 'cock', 'cunt', 'whore', 'slut',
    'nigger', 'nigga', 'faggot', 'retard', 'motherfucker',
    'bullshit', 'jackass', 'dumbass', 'piss', 'crap',
    'stfu', 'gtfo', 'fk', 'fuk', 'fucker',
    'bitchy', 'slutty', 'horny', 'penis', 'vagina',
    'boob', 'porn', 'sex', 'nude', 'naked',
];

function containsProfanity(text) {
    const normalized = text.toLowerCase().trim();
    return BANNED_WORDS.some((word) => {
        const escaped = word.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const regex = new RegExp(`(^|\\s|[^a-zA-Z\u00C0-\u1EF9])${escaped}($|\\s|[^a-zA-Z\u00C0-\u1EF9])`, 'i');
        return regex.test(` ${normalized} `) || normalized === word;
    });
}

// Helper to read platform settings synced from Admin Panel in MongoDB
const getPlatformSettings = async () => {
    try {
        const mongoose = require('mongoose');
        if (mongoose.connection.readyState !== 1 || !mongoose.connection.db) return {};
        const doc = await mongoose.connection.db.collection('systemsettings').findOne({ key: 'platform_settings' });
        return (doc && doc.settings) || {};
    } catch {
        return {};
    }
};

// Register
const register = async (req, res) => {
    try {
        const platformSettings = await getPlatformSettings();
        if (platformSettings.maintenance_mode === true || platformSettings.maintenance_mode === 'true') {
            return res.status(503).json({ message: 'System is currently under maintenance. Please try again later.', code: 'MAINTENANCE_MODE' });
        }
        if (platformSettings.registration_enabled === false || platformSettings.registration_enabled === 'false') {
            return res.status(403).json({ message: 'New user registration is currently disabled by administrator.', code: 'REGISTRATION_DISABLED' });
        }
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ errors: errors.array() });
        }
        const { name, email, password } = req.body;

        // Validate name length (max 20 characters including spaces)
        if (name && name.length > 20) {
            return res.status(400).json({ message: 'Username must not exceed 20 characters' });
        }

        // Check for profanity in username
        if (name && containsProfanity(name)) {
            return res.status(400).json({ message: 'Username contains inappropriate language. Please choose a different name.' });
        }

        // Check for existing email user (ONLY email auth type)
        let user = await User.findOne({
            email,
            $or: [
                { authType: 'email' },
                { authType: { $exists: false } } // Legacy users
            ]
        });

        if (user) {
            // If legacy user, update to email auth type
            if (!user.authType) {
                user.authType = 'email';
                await user.save();
            }

            // Email user already exists - check verification status
            if (!user.isEmailVerified) {
                // Gửi lại email xác thực
                const emailVerificationToken = authService.generateVerificationToken();
                user.emailVerificationToken = emailVerificationToken;
                await user.save();
                const verifyUrl = authService.buildVerifyUrl(emailVerificationToken, email);

                await authService.sendVerificationEmail(
                    email, name, verifyUrl,
                    'Entertainment World Account Email Verification Resend'
                );
                return res.status(200).json({
                    message: 'This email has already been registered but not yet verified. A verification email has been resent, please check your inbox.'
                });

            }
            // Email user already exists and verified - return error
            return res.status(400).json({ message: 'User already exists' });
        }

        // No email user found - REGISTER (create new)
        const emailVerificationToken = authService.generateVerificationToken();
        const username = await generateUniqueUsername(name, email, User);
        user = new User({
            name,
            username,
            email,
            password,
            authType: 'email',
            emailVerificationToken,
            isEmailVerified: false
        });
        await user.save();

        // Gửi email xác thực bằng Brevo (HTTPS)
        const verifyUrl = authService.buildVerifyUrl(emailVerificationToken, email);

        await authService.sendVerificationEmail(
            email, name, verifyUrl,
            'Entertainment World Account Email Verification'
        );

        return res.status(201).json({
            message: 'Registration successful! Please check your email to verify your account.',
        });
    } catch (err) {
        res.status(500).json({ message: 'Server error' });
    }
};

// Login
const login = async (req, res) => {
    try {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ errors: errors.array() });
        }
        const { email, password } = req.body;

        // Check for existing email user (including legacy users without authType)
        const user = await User.findOne({
            email,
            $or: [
                { authType: 'email' },
                { authType: { $exists: false } } // Legacy users
            ]
        });

        if (!user) {
            return res.status(400).json({ message: 'Invalid credentials' });
        }

        if (user.isBanned) {
            return res.status(403).json({
                message: user.banReason ? `Account suspended: ${user.banReason}` : 'Your account has been suspended by an administrator.',
                code: 'ACCOUNT_BANNED'
            });
        }

        // If legacy user, update to email auth type
        if (!user.authType) {
            user.authType = 'email';
            await user.save();
        }
        if (!user.isEmailVerified) {
            return res.status(403).json({ message: 'Account email not verified, please check your email to verify.' });
        }
        const isMatch = await user.comparePassword(password);
        if (!isMatch) {
            return res.status(400).json({ message: 'Invalid credentials' });
        }
        
        await createSessionAndSendResponse(user, res, 200, req);
    } catch (err) {
        res.status(500).json({ message: 'Server error' });
    }
};

// Google login / link route (server verifies Google ID token or access token from mobile)
const googleLogin = async (req, res) => {
    try {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ errors: errors.array() });
        }

        const { credential, accessToken } = req.body;

        let email, sub, name, avatar, email_verified;

        if (credential) {
            // Flow 1: ID Token (from website) — verify with Google Auth Library
            const { OAuth2Client } = require('google-auth-library');
            const allowedClientIds = [
                process.env.GOOGLE_CLIENT_ID,
                process.env.NEXT_PUBLIC_GOOGLE_CLIENT_ID,
                process.env.GOOGLE_CLIENT_ID_IOS,
                process.env.GOOGLE_CLIENT_ID_ANDROID,
            ].filter(Boolean);
            
            const primaryClientId = allowedClientIds[0];
            const client = new OAuth2Client(primaryClientId);
            const ticket = await client.verifyIdToken({ 
                idToken: credential, 
                audience: allowedClientIds 
            });
            const payload = ticket.getPayload();
            if (!payload) return res.status(401).json({ message: 'Invalid Google token' });

            email = payload.email;
            sub = payload.sub;
            name = payload.name;
            avatar = payload.picture;
            email_verified = payload.email_verified;
        } else if (accessToken) {
            // Flow 2: Access Token (from Expo Go mobile app) — verify with Google UserInfo API
            try {
                const axios = require('axios');
                const googleRes = await axios.get('https://www.googleapis.com/userinfo/v2/me', {
                    headers: { Authorization: `Bearer ${accessToken}` },
                });
                
                const googleUserInfo = googleRes.data;
                
                email = googleUserInfo.email;
                sub = googleUserInfo.id;
                name = googleUserInfo.name;
                avatar = googleUserInfo.picture;
                email_verified = googleUserInfo.verified_email;
            } catch {
                return res.status(401).json({ message: 'Could not verify Google account' });
            }
        } else {
            return res.status(400).json({ message: 'Google credential or access token is required' });
        }

        if (!email) {
            return res.status(401).json({ message: 'Could not retrieve email from Google account' });
        }

        // Check if Google user already exists (email + authType: 'google')
        let user = await User.findOne({ email, authType: 'google' });

        if (user) {
            // Google user exists - LOGIN
            if (user.isBanned) {
                return res.status(403).json({
                    message: user.banReason ? `Account suspended: ${user.banReason}` : 'Your account has been suspended by an administrator.',
                    code: 'ACCOUNT_BANNED'
                });
            }

            // Update user info if needed
            if (name && user.name !== name) {
                user.name = name;
            }

            // Cập nhật avatar và originalAvatar nếu cần
            if (avatar) {
                const isR2 = (url) => typeof url === 'string' && (url.includes('.r2.dev') || url.includes('.r2.cloudflarestorage.com'));

                // Nếu chưa có originalAvatar hoặc chưa lưu trên R2
                if (!user.originalAvatar || user.originalAvatar === '' || !isR2(user.originalAvatar)) {
                    // Download và optimize avatar lên R2
                    const optimizedAvatar = await authService.downloadAndOptimizeAvatar(avatar, user._id);
                    user.originalAvatar = optimizedAvatar;
                }

                // Chỉ cập nhật avatar nếu user chưa upload custom avatar
                if (!user.avatar || user.avatar === '' || user.avatar === user.originalAvatar || !isR2(user.avatar)) {
                    user.avatar = user.originalAvatar; // Dùng bản tối ưu R2
                }
            }
            if (!user.username) {
                user.username = await generateUniqueUsername(user.name || name || email, email, User);
            }
            await user.save();

            return createSessionAndSendResponse(user, res, 200, req);
        }

        // Google user doesn't exist - REGISTER (create new)
        // Download and optimize avatar first to R2
        const optimizedAvatar = avatar ? await authService.downloadAndOptimizeAvatar(avatar, sub) : '';
        const generatedUsername = await generateUniqueUsername(name || email, email, User);

        user = await User.findOneAndUpdate(
            { email, authType: 'google' },
            {
                name: name || email,
                username: generatedUsername,
                email,
                authType: 'google',
                providerId: sub,
                avatar: optimizedAvatar,
                originalAvatar: optimizedAvatar, // Lưu avatar đã optimize
                isEmailVerified: !!email_verified,
                emailVerificationToken: ''
            },
            { upsert: true, returnDocument: 'after', setDefaultsOnInsert: true }
        );

        return createSessionAndSendResponse(user, res, 201, req);
    } catch {
        res.status(500).json({ message: 'Server error' });
    }
};


// Logout
const logout = async (req, res) => {
    try {
        // Lấy token từ header hoặc cookie (không bắt buộc dùng middleware auth)
        let token = req.token || req.cookies?.token;
        if (!token) {
            const authHeader = req.headers.authorization;
            if (authHeader && authHeader.startsWith('Bearer ')) {
                token = authHeader.substring(7);
            }
        }

        if (token) {
            try {
                const decoded = jwt.decode(token);
                if (decoded && decoded.exp) {
                    const expiresAt = new Date(decoded.exp * 1000);
                    
                    // Blacklist token nếu chưa hết hạn
                    if (expiresAt > new Date()) {
                        const exists = await BlacklistedToken.exists({ token });
                        if (!exists) {
                            const blacklistedToken = new BlacklistedToken({
                                token,
                                expiresAt,
                            });
                            await blacklistedToken.save();
                        }
                    }

                    // Nếu trong token có sessionId thì xóa session tương ứng
                    if (decoded.sessionId) {
                        await Session.deleteOne({ _id: decoded.sessionId });
                    }
                }
            } catch (jwtErr) {
                console.warn('Decode/blacklist token failed on logout:', jwtErr);
            }
        }

        // Delete database session matching refreshToken
        const refreshToken = req.cookies?.refreshToken || req.body?.refreshToken;
        if (refreshToken) {
            await Session.deleteOne({ refreshToken });
        }

        // Clear HttpOnly cookies
        res.clearCookie('token', {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'lax',
            path: '/'
        });

        res.clearCookie('refreshToken', {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'lax',
            path: '/'
        });

        res.json({ message: 'Logged out successfully' });
    } catch (error) {
        console.error('Logout controller error:', error);
        res.status(500).json({ message: 'Server error' });
    }
};

const refreshToken = async (req, res) => {
    try {
        const oldRefreshToken = req.cookies?.refreshToken || req.body?.refreshToken;
        if (!oldRefreshToken) {
            return res.status(401).json({ message: 'Refresh token missing' });
        }

        const session = await Session.findOne({ refreshToken: oldRefreshToken });
        if (!session) {
            res.clearCookie('refreshToken', {
                httpOnly: true,
                secure: process.env.NODE_ENV === 'production',
                sameSite: 'lax',
                path: '/'
            });
            return res.status(401).json({ message: 'Session not found' });
        }

        if (session.expiresAt && session.expiresAt < new Date()) {
            await Session.deleteOne({ _id: session._id });
            res.clearCookie('refreshToken', {
                httpOnly: true,
                secure: process.env.NODE_ENV === 'production',
                sameSite: 'lax',
                path: '/'
            });
            return res.status(401).json({ message: 'Session expired' });
        }

        const sessionUser = await User.findById(session.userId).select('isBanned banReason').lean();
        if (!sessionUser || sessionUser.isBanned) {
            await Session.deleteOne({ _id: session._id });
            res.clearCookie('refreshToken', {
                httpOnly: true,
                secure: process.env.NODE_ENV === 'production',
                sameSite: 'lax',
                path: '/'
            });
            return res.status(403).json({
                message: sessionUser?.banReason ? `Account suspended: ${sessionUser.banReason}` : 'Account suspended or removed',
                code: 'ACCOUNT_BANNED'
            });
        }

        const token = authService.createToken(session.userId, session._id);

        res.cookie('token', token, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'lax',
            path: '/',
            maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
        });

        const newRefreshToken = crypto.randomBytes(40).toString('hex');
        const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || req.ip || '';
        
        session.refreshToken = newRefreshToken;
        session.lastActive = new Date();
        session.expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000); // 30 days
        
        if (ip && ip !== session.ip) {
            session.ip = ip;
            session.location = await authService.getLocationFromIP(ip);
        }
        
        await session.save();

        res.cookie('refreshToken', newRefreshToken, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'lax',
            path: '/',
            maxAge: 30 * 24 * 60 * 60 * 1000 // 30 days
        });

        res.json({ token });
    } catch (err) {
        console.error('Error refreshing token:', err);
        res.status(500).json({ message: 'Server error' });
    }
};

const getSessions = async (req, res) => {
    try {
        const userId = req.user;
        const currentRefreshToken = req.cookies?.refreshToken;
        const currentSessionId = req.sessionId ? String(req.sessionId) : (req.query?.sessionId ? String(req.query.sessionId) : null);
        
        const sessions = await Session.find({ userId }).sort({ lastActive: -1 });
        
        const mappedSessions = sessions.map(session => ({
            _id: session._id,
            device: session.device,
            ip: session.ip,
            location: session.location || 'Unknown Location',
            lastActive: session.lastActive,
            isCurrent: Boolean(
                (currentSessionId && String(session._id) === currentSessionId) ||
                (currentRefreshToken && session.refreshToken === currentRefreshToken)
            )
        }));
        
        res.json(mappedSessions);
    } catch (err) {
        console.error('Error getting sessions:', err);
        res.status(500).json({ message: 'Server error' });
    }
};

const revokeSession = async (req, res) => {
    try {
        const { id } = req.params;
        const userId = req.user;
        
        const deletedSession = await Session.findOneAndDelete({ _id: id, userId });
        if (!deletedSession) {
            return res.status(404).json({ message: 'Session not found' });
        }
        
        res.json({ message: 'Session revoked successfully' });
    } catch (err) {
        console.error('Error revoking session:', err);
        res.status(500).json({ message: 'Server error' });
    }
};

const revokeAllOtherSessions = async (req, res) => {
    try {
        const userId = req.user;
        const currentRefreshToken = req.cookies?.refreshToken;
        const currentSessionId = req.sessionId || req.body?.sessionId || req.query?.sessionId;
        
        if (!currentRefreshToken && !currentSessionId) {
            return res.status(400).json({ message: 'Current session identifier missing' });
        }
        
        const filter = { userId };
        if (currentSessionId) {
            filter._id = { $ne: currentSessionId };
        } else if (currentRefreshToken) {
            filter.refreshToken = { $ne: currentRefreshToken };
        }
        
        await Session.deleteMany(filter);
        
        res.json({ message: 'All other sessions revoked successfully' });
    } catch (err) {
        console.error('Error revoking all other sessions:', err);
        res.status(500).json({ message: 'Server error' });
    }
};

// Get profile
const getProfile = async (req, res) => {
    try {
        // req.user chứa userId từ token đã được middleware auth đính kèm
        const user = await User.findById(req.user).select('-password -emailVerificationToken');
        if (!user) {
            return res.status(404).json({ message: 'User not found' });
        }

        res.json({
            user: authService.formatUserResponse(user),
            token: req.token
        });
    } catch {
        res.status(500).json({ message: 'Server error' });
    }
};

// Get public profile
const getPublicProfile = async (req, res) => {
    try {
        const identifier = (req.params.id || '').trim();
        if (!identifier) {
            return res.status(404).json({ message: 'User not found' });
        }

        // Single batched $or query to check username, Hashid, or ObjectId in ONE database round-trip
        const lower = identifier.toLowerCase();
        const orConditions = [{ username: lower }];
        const decodedId = decodeId(identifier);
        if (decodedId) {
            orConditions.push({ _id: decodedId });
        }
        if (mongoose.Types.ObjectId.isValid(identifier)) {
            orConditions.push({ _id: identifier });
        }

        const user = await User.findOne({ $or: orConditions })
            .select('name username avatar originalAvatar createdAt friends friendRequests sentFriendRequests')
            .lean();

        if (!user) {
            return res.status(404).json({ message: 'User not found' });
        }

        const viewerId = req.user ? req.user.toString() : null;
        const isOwner = viewerId && user._id.toString() === viewerId;
        const isFriend = viewerId && user.friends?.some(friendId => friendId.toString() === viewerId);
        const canViewRecentlyWatched = isOwner || isFriend;

        let friendStatus = 'none';
        if (isFriend) {
            friendStatus = 'friends';
        } else if (viewerId && user.friendRequests?.some(id => id.toString() === viewerId)) {
            friendStatus = 'request_sent';
        } else if (viewerId && user.sentFriendRequests?.some(id => id.toString() === viewerId)) {
            friendStatus = 'request_received';
        }

        const recentlyWatched = canViewRecentlyWatched
            ? await WatchProgress.aggregate([
                { $match: { userId: user._id } },
                { $sort: { lastWatched: -1 } },
                {
                    $group: {
                        _id: "$contentId",
                        doc: { $first: "$$ROOT" }
                    }
                },
                { $replaceRoot: { newRoot: "$doc" } },
                { $sort: { lastWatched: -1 } },
                { $limit: 20 },
                { $project: { contentId: 1, isTVShow: 1, title: 1, poster: 1 } }
            ])
            : [];

        res.json({
            user: {
                _id: user._id,
                hashId: encodeId(user._id),
                username: user.username || '',
                name: user.name,
                avatar: user.avatar,
                originalAvatar: user.originalAvatar,
                createdAt: user.createdAt,
            },
            friendStatus,
            recentlyWatched
        });
    } catch {
        res.status(500).json({ message: 'Server error' });
    }
};

// Update profile
const updateProfile = async (req, res) => {
    try {
        const { name, username, avatar } = req.body;

        const user = await User.findById(req.user);
        if (!user) {
            return res.status(404).json({ message: 'User not found' });
        }

        // Validate name length (max 20 characters including spaces)
        if (name !== undefined && name.length > 20) {
            return res.status(400).json({ message: 'Name must not exceed 20 characters' });
        }

        // Check for profanity in name
        if (name !== undefined && containsProfanity(name)) {
            return res.status(400).json({ message: 'Name contains inappropriate language. Please choose a different name.' });
        }

        // Validate and update username
        if (username !== undefined && username !== null) {
            const validation = validateUsername(username);
            if (!validation.valid) {
                return res.status(400).json({ message: validation.message });
            }
            if (containsProfanity(username)) {
                return res.status(400).json({ message: 'Username contains inappropriate language.' });
            }
            const normalizedUsername = username.toLowerCase().trim();
            if (normalizedUsername !== user.username) {
                // Cooldown: 14 days between username changes (if previously changed)
                if (user.usernameChangedAt) {
                    const cooldownDays = 14;
                    const cooldownMs = cooldownDays * 24 * 60 * 60 * 1000;
                    const elapsed = Date.now() - new Date(user.usernameChangedAt).getTime();
                    if (elapsed < cooldownMs) {
                        const remainingDays = Math.ceil((cooldownMs - elapsed) / (24 * 60 * 60 * 1000));
                        return res.status(400).json({ 
                            message: `Bạn chỉ có thể đổi username 14 ngày một lần. Vui lòng thử lại sau ${remainingDays} ngày.` 
                        });
                    }
                }

                const existingUser = await User.findOne({ username: normalizedUsername });
                if (existingUser && existingUser._id.toString() !== user._id.toString()) {
                    return res.status(400).json({ message: 'Username này đã được sử dụng. Vui lòng chọn username khác.' });
                }
                user.username = normalizedUsername;
                user.usernameChangedAt = new Date();
            }
        }

        // Cập nhật thông tin
        if (name !== undefined) user.name = name;
        if (avatar !== undefined) {
            // Nếu avatar là empty string, khôi phục originalAvatar (nếu có)
            if (avatar === '') {
                // Xóa custom avatar cũ trên R2 nếu có
                if (user.avatar && user.avatar !== user.originalAvatar) {
                    await deleteAvatar(user.avatar);
                }

                if (user.originalAvatar && user.originalAvatar !== '') {
                    user.avatar = user.originalAvatar;
                } else {
                    user.avatar = '';
                }
            }
            // Nếu avatar là data URL, optimize và upload lên Cloudflare R2
            else if (avatar.startsWith('data:image/')) {
                try {
                    const imageBuffer = base64ToBuffer(avatar);

                    // Validate image
                    const isValid = await validateImage(imageBuffer);
                    if (!isValid) {
                        return res.status(400).json({ message: 'Invalid image format' });
                    }

                    // Optimize to WebP buffer
                    const webpBuffer = await optimizeAvatarToBuffer(imageBuffer);

                    // Xóa custom avatar cũ trên R2 nếu có
                    if (user.avatar && user.avatar !== user.originalAvatar) {
                        await deleteAvatar(user.avatar);
                    }

                    // Upload lên R2 nếu đã cấu hình
                    if (isR2Configured()) {
                        const r2Url = await uploadAvatar(webpBuffer, user._id);
                        user.avatar = r2Url;
                    } else {
                        // Fallback sang base64 nếu R2 chưa bật
                        user.avatar = `data:image/webp;base64,${webpBuffer.toString('base64')}`;
                    }
                } catch {
                    return res.status(400).json({ message: 'Failed to process avatar image' });
                }
            }
            // Nếu avatar là HTTP(S) URL, giữ nguyên
            else if (avatar.startsWith('http://') || avatar.startsWith('https://')) {
                user.avatar = avatar;
            } else {
                return res.status(400).json({ message: 'Invalid avatar format' });
            }
        }

        await user.save();

        // Trả về user đã cập nhật (không bao gồm password)
        const updatedUser = await User.findById(req.user).select('-password -emailVerificationToken');

        res.json({
            user: authService.formatUserResponse(updatedUser)
        });
    } catch (error) {
        if (error.code === 11000 || (error.name === 'MongoServerError' && error.code === 11000)) {
            return res.status(400).json({ message: 'Username này đã được sử dụng. Vui lòng chọn username khác.' });
        }
        res.status(500).json({ message: 'Server error', error: error.message });
    }
};

// Verify email
const verifyEmail = async (req, res) => {
    const { token, email } = req.query;
    if (!token || !email) {
        return res.status(400).json({ message: 'Missing token or email' });
    }
    const user = await User.findOne({
        email,
        $or: [
            { authType: 'email' },
            { authType: { $exists: false } } // Legacy users
        ]
    });
    if (!user) {
        return res.status(400).json({ message: 'Invalid or expired token' });
    }

    // If legacy user, update to email auth type
    if (!user.authType) {
        user.authType = 'email';
        await user.save();
    }
    // Nếu đã xác thực rồi, báo lỗi
    if (user.isEmailVerified) {
        return res.status(400).json({ message: 'Account already verified or link expired.' });
    }
    // Nếu chưa xác thực, kiểm tra token
    if (user.emailVerificationToken !== token) {
        return res.status(400).json({ message: 'Invalid or expired token' });
    }
    user.isEmailVerified = true;
    user.emailVerificationToken = '';
    await user.save();
    return res.json({
        message: 'Email verification successful! You can now login.'
    });
};

// Check email verified
const checkEmailVerified = async (req, res) => {
    const { email } = req.query;
    if (!email) {
        return res.status(400).json({ message: 'Missing email' });
    }
    const user = await User.findOne({
        email,
        $or: [
            { authType: 'email' },
            { authType: { $exists: false } } // Legacy users
        ]
    });
    if (!user) {
        return res.status(404).json({ message: 'User not found' });
    }
    return res.json({ isEmailVerified: !!user.isEmailVerified });
};

// ================= WATCHLIST ENDPOINTS =================
// Add to watchlist
const addToWatchlist = async (req, res) => {
    try {
        const { id, title, poster_path, type } = req.body;
        if (!id || !title || !poster_path) {
            return res.status(400).json({ message: 'Missing movie information' });
        }
        const user = await User.findById(req.user);
        if (!user) return res.status(404).json({ message: 'User not found' });
        // Kiểm tra trùng bằng cách convert cả 2 về String để phòng hờ Mobile App gửi string / Web App gửi number
        if (user.watchlist.some(m => String(m.id) === String(id))) {
            return res.status(400).json({ message: 'Movie already in watchlist' });
        }
        user.watchlist.push({ id: Number(id) || id, title, poster_path, type: type || 'movie' });
        await user.save();
        res.json({ message: 'Added to watchlist', watchlist: user.watchlist });
    } catch (err) {
        res.status(500).json({ message: 'Server error' });
    }
};

// Remove from watchlist
const removeFromWatchlist = async (req, res) => {
    try {
        const { id } = req.body;
        if (!id) return res.status(400).json({ message: 'Missing movie id' });
        const user = await User.findById(req.user);
        if (!user) return res.status(404).json({ message: 'User not found' });
        user.watchlist = user.watchlist.filter(m => String(m.id) !== String(id));
        await user.save();
        res.json({ message: 'Removed from watchlist', watchlist: user.watchlist });
    } catch (err) {
        res.status(500).json({ message: 'Server error' });
    }
};

// Get watchlist
const getWatchlist = async (req, res) => {
    try {
        const user = await User.findById(req.user);
        if (!user) return res.status(404).json({ message: 'User not found' });
        res.json({ watchlist: user.watchlist });
    } catch (err) {
        res.status(500).json({ message: 'Server error' });
    }
};

// ================= ADMIN API ENDPOINTS =================
// Get all users
const getUsers = async (req, res) => {
    try {
        const users = await User.find({}).select('-password -emailVerificationToken');
        res.json(users);
    } catch (err) {
        res.status(500).json({ message: 'Server error' });
    }
};

// Get user by ID
const getUserById = async (req, res) => {
    try {
        const user = await User.findById(req.params.id).select('-password -emailVerificationToken');
        if (!user) {
            return res.status(404).json({ message: 'User not found' });
        }
        res.json(user);
    } catch (err) {
        res.status(500).json({ message: 'Server error' });
    }
};

// Update user by ID
const updateUser = async (req, res) => {
    try {
        const { name, email, avatar, isEmailVerified, watchlist } = req.body;

        const user = await User.findById(req.params.id);
        if (!user) {
            return res.status(404).json({ message: 'User not found' });
        }

        // Cập nhật thông tin
        if (name) user.name = name;
        if (email) user.email = email;
        if (avatar !== undefined) user.avatar = avatar;
        if (isEmailVerified !== undefined) user.isEmailVerified = isEmailVerified;
        if (watchlist !== undefined) user.watchlist = watchlist;

        await user.save();

        // Trả về user đã cập nhật (không bao gồm password)
        const updatedUser = await User.findById(req.params.id).select('-password -emailVerificationToken');
        res.json(updatedUser);
    } catch (err) {
        res.status(500).json({ message: 'Server error' });
    }
};

// Delete user by ID
const deleteUser = async (req, res) => {
    try {
        const user = await User.findById(req.params.id);
        if (!user) {
            return res.status(404).json({ message: 'User not found' });
        }

        await User.findByIdAndDelete(req.params.id);
        res.json({ message: 'User deleted successfully' });
    } catch (err) {
        res.status(500).json({ message: 'Server error' });
    }
};

// ===== Mobile App Google OAuth (server-side flow) =====
// Bước 1: Redirect trình duyệt tới Google OAuth
const DEFAULT_MOBILE_RETURN_URI = 'ntnmovie://auth';
const GOOGLE_MOBILE_STATE_AUDIENCE = 'google-mobile-oauth';
const GOOGLE_MOBILE_STATE_ISSUER = 'ntn-server';

const getGoogleMobileRedirectUri = (req) => {
    const baseUrl = process.env.GOOGLE_REDIRECT_BASE_URL ||
        `${req.headers['x-forwarded-proto'] || req.protocol}://${req.headers['x-forwarded-host'] || req.get('host')}`;
    return `${baseUrl.replace(/\/$/, '')}/api/auth/google/mobile-callback`;
};

const getValidMobileReturnUri = (candidate) => {
    if (!candidate) return DEFAULT_MOBILE_RETURN_URI;
    if (typeof candidate !== 'string' || candidate.length > 2048) return null;

    try {
        const parsed = new URL(candidate);
        if (parsed.username || parsed.password || parsed.hash || parsed.search) return null;

        const isNativeAppUri = parsed.protocol === 'ntnmovie:' &&
            (parsed.hostname === 'auth' || parsed.pathname === '/auth');
        const isExpoGoUri = parsed.protocol === 'exp:' && parsed.pathname.endsWith('/--/auth');

        return isNativeAppUri || isExpoGoUri ? parsed.toString() : null;
    } catch {
        return null;
    }
};

const createGoogleMobileState = (returnUri) => jwt.sign(
    { returnUri, nonce: crypto.randomBytes(16).toString('hex') },
    process.env.JWT_SECRET,
    {
        expiresIn: '10m',
        audience: GOOGLE_MOBILE_STATE_AUDIENCE,
        issuer: GOOGLE_MOBILE_STATE_ISSUER
    }
);

const readGoogleMobileReturnUri = (state) => {
    if (!state || !process.env.JWT_SECRET) return null;

    try {
        const payload = jwt.verify(state, process.env.JWT_SECRET, {
            audience: GOOGLE_MOBILE_STATE_AUDIENCE,
            issuer: GOOGLE_MOBILE_STATE_ISSUER
        });
        return getValidMobileReturnUri(payload.returnUri);
    } catch {
        return null;
    }
};

const escapeHtml = (value) => String(value)
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');

const sendMobileAuthRedirect = (req, res, returnUri, params) => {
    const callbackUri = new URL(returnUri);
    Object.entries(params).forEach(([key, value]) => callbackUri.searchParams.set(key, value));

    const callbackUrl = callbackUri.toString();
    const isAndroidExpoGo = callbackUri.protocol === 'exp:' && /android/i.test(req.get('user-agent') || '');
    const launchUrl = isAndroidExpoGo
        ? `intent://${callbackUrl.slice('exp://'.length)}#Intent;scheme=exp;package=host.exp.exponent;end`
        : callbackUrl;
    const launchJson = JSON.stringify(launchUrl).replace(/</g, '\\u003c');
    const callbackJson = JSON.stringify(callbackUrl).replace(/</g, '\\u003c');

    res.type('html').send(`<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Returning to NTN</title></head><body style="background:#000;color:#fff;font-family:sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;margin:0"><p style="font-size:18px">Returning to the app...</p><p style="margin-top:20px"><a href="${escapeHtml(launchUrl)}" style="color:#E50914;font-size:16px;text-decoration:underline;padding:15px 30px;border:1px solid #E50914;border-radius:8px;display:inline-block">Open NTN</a></p><script>window.location.replace(${launchJson});setTimeout(function(){window.location.replace(${callbackJson});},1000);</script></body></html>`);
};

const googleMobileInit = (req, res) => {
    let returnUri = DEFAULT_MOBILE_RETURN_URI;

    try {
        const requestedReturnUri = getValidMobileReturnUri(req.query.return_uri);
        if (!requestedReturnUri) {
            return res.status(400).send('Invalid mobile return URI');
        }
        returnUri = requestedReturnUri;

        const clientId = process.env.GOOGLE_CLIENT_ID || process.env.NEXT_PUBLIC_GOOGLE_CLIENT_ID;
        if (!clientId || !process.env.JWT_SECRET) {
            return sendMobileAuthRedirect(req, res, returnUri, { error: 'server_config' });
        }

        // GOOGLE_REDIRECT_BASE_URL cho phép cấu hình redirect URI chính xác
        // Local dev: http://localhost:3001 (Google chấp nhận localhost)
        // Production: https://server-nextjs-film.onrender.com
        const redirectUri = getGoogleMobileRedirectUri(req);
        const state = createGoogleMobileState(returnUri);

        console.log('Google OAuth redirect URI:', redirectUri);

        const authUrl = 'https://accounts.google.com/o/oauth2/v2/auth?' +
            `client_id=${encodeURIComponent(clientId)}&` +
            `redirect_uri=${encodeURIComponent(redirectUri)}&` +
            'response_type=code&' +
            'scope=openid%20profile%20email&' +
            'prompt=select_account&' +
            `state=${encodeURIComponent(state)}`;

        res.redirect(authUrl);
    } catch (error) {
        console.error('Google mobile init error:', error);
        sendMobileAuthRedirect(req, res, returnUri, { error: 'init_failed' });
    }
};

// Bước 2: Nhận callback từ Google, tạo/tìm user, trả về HTML page redirect về app
const googleMobileCallback = async (req, res) => {
    let returnUri = DEFAULT_MOBILE_RETURN_URI;
    const sendResult = (params) => sendMobileAuthRedirect(req, res, returnUri, params);

    try {
        const { code, error: googleError, state } = req.query;
        const signedReturnUri = readGoogleMobileReturnUri(state);
        if (!signedReturnUri) {
            return sendResult({ error: 'invalid_state' });
        }
        returnUri = signedReturnUri;

        if (googleError || !code) {
            return sendResult({ error: googleError || 'no_code' });
        }

        const clientId = process.env.GOOGLE_CLIENT_ID || process.env.NEXT_PUBLIC_GOOGLE_CLIENT_ID;
        const clientSecret = process.env.GOOGLE_CLIENT_SECRET;

        if (!clientId || !clientSecret) {
            console.error('Missing GOOGLE_CLIENT_ID or GOOGLE_CLIENT_SECRET');
            return sendResult({ error: 'server_config' });
        }

        // Construct redirect URI from request (works on both Render and local)
        const redirectUri = getGoogleMobileRedirectUri(req);

        console.log('Google callback - redirectUri:', redirectUri);

        // Đổi authorization code lấy access token
        const axios = require('axios');
        const tokenResponse = await axios.post('https://oauth2.googleapis.com/token', {
            code,
            client_id: clientId,
            client_secret: clientSecret,
            redirect_uri: redirectUri,
            grant_type: 'authorization_code',
        });

        const { access_token } = tokenResponse.data;

        // Lấy thông tin user từ Google
        const userInfoResponse = await axios.get('https://www.googleapis.com/userinfo/v2/me', {
            headers: { Authorization: `Bearer ${access_token}` },
        });

        const googleUserInfo = userInfoResponse.data;
        const email = googleUserInfo.email;
        const sub = googleUserInfo.id;
        const name = googleUserInfo.name;
        const avatar = googleUserInfo.picture;
        const email_verified = googleUserInfo.verified_email;

        if (!email) {
            return sendResult({ error: 'no_email' });
        }

        // Tối ưu và upload avatar lên R2 nếu có
        let optimizedAvatar = avatar || '';
        if (avatar && avatar.startsWith('http')) {
            try {
                optimizedAvatar = await authService.downloadAndOptimizeAvatar(avatar, sub);
            } catch {
                optimizedAvatar = avatar;
            }
        }

        // Tìm hoặc tạo user
        let user = await User.findOne({ email, authType: 'google' });

        if (user) {
            if (name && user.name !== name) user.name = name;
            if (optimizedAvatar && (!user.avatar || user.avatar === '' || user.avatar.startsWith('http://') || user.avatar.includes('googleusercontent.com'))) {
                user.avatar = optimizedAvatar;
                user.originalAvatar = optimizedAvatar;
            }
            await user.save();
        } else {
            user = await User.findOneAndUpdate(
                { email, authType: 'google' },
                {
                    name: name || email,
                    email,
                    authType: 'google',
                    providerId: sub,
                    avatar: optimizedAvatar,
                    originalAvatar: optimizedAvatar,
                    isEmailVerified: !!email_verified,
                    emailVerificationToken: ''
                },
                { upsert: true, returnDocument: 'after', setDefaultsOnInsert: true }
            );
        }

        // Tạo Session & JWT token
        const sessionId = new (require('mongoose').Types.ObjectId)();
        const token = authService.createToken(user._id, sessionId);
        const refreshToken = crypto.randomBytes(40).toString('hex');
        const userAgent = req.headers['user-agent'] || '';
        const device = authService.parseUserAgent(userAgent);
        const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || req.ip || '';
        const location = await authService.getLocationFromIP(ip);
        const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);

        await Session.create({
            _id: sessionId,
            userId: user._id,
            refreshToken,
            userAgent,
            device,
            ip,
            location,
            expiresAt
        });

        // Trả về HTML page sẽ redirect về app bằng JavaScript
        console.log('Google login success for:', email);
        sendResult({ token });
    } catch (error) {
        console.error('Google mobile callback error:', error.response?.data || error.message);
        sendResult({ error: 'server_error' });
    }
};

module.exports = {
    validateRequest,
    rateLimitMiddleware,
    register,
    login,
    googleLogin,
    googleMobileInit,
    googleMobileCallback,

    logout,
    refreshToken,
    getSessions,
    revokeSession,
    revokeAllOtherSessions,
    getProfile,
    getPublicProfile,
    updateProfile,
    verifyEmail,
    checkEmailVerified,
    forgotPassword,
    resetPassword,
    checkResetToken,
    addToWatchlist,
    removeFromWatchlist,
    getWatchlist,
    getUsers,
    getUserById,
    updateUser,
    deleteUser
};
