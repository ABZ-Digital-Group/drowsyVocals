// BCRYPT SETUP
const bcrypt = require('bcrypt');
const saltRounds = 10;
const crypto = require('crypto');

require('dotenv').config();
const path = require('path');
const fs = require('fs');
const http = require('http');
const https = require('https');

// LOAD NPM PACKAGES
const express = require('express');
const session = require('express-session');
const MongoStore = require('connect-mongo').default;
const flash = require('connect-flash');
const multer = require('multer');
const { MongoClient, ObjectId } = require('mongodb');
const { Server } = require('socket.io');
const { createBotService } = require('./services/botService');
const { createPrivacyDataExportPdf } = require('./services/privacyDataExportPdf');
const { canViewPageForUser } = require('./services/pageVisibility');
const {
    normalizePublicBaseUrl,
    serializeForInlineScript
} = require('./services/security');
const {
    STAFF_ACTIVITY_TIME_ZONE,
    clipActivitySession,
    getStaffActivityWindow,
    shiftDateKey,
    splitActivityAcrossDays
} = require('./services/staffActivity');
const { getAllowedInviteData } = require('./services/inviteWhitelist');

const app = express();

// ENVIRONMENT VARIABLES
const PORT = Number(process.env.PORT) || 3000;
const mongoUri = process.env.MONGODB_URI;
const dbname = process.env.MONGODB_DATABASE;
const isProduction = process.env.NODE_ENV === 'production';
const allowInsecureMongo = process.env.MONGODB_ALLOW_INSECURE === 'true';
const sessionSecret = process.env.SESSION_SECRET || (isProduction ? null : crypto.randomBytes(32).toString('hex'));
const mongoTlsEnabled = (() => {
    if (process.env.MONGODB_TLS === 'true') return true;
    if (!mongoUri) return false;

    try {
        const parsedUri = new URL(mongoUri);
        return parsedUri.protocol === 'mongodb+srv:' || parsedUri.searchParams.get('tls') === 'true';
    } catch {
        return false;
    }
})();
const botService = createBotService({
    baseUrl: process.env.BOT_API_URL,
    secret: process.env.BOT_API_SECRET || process.env.BOT_API_TOKEN,
});
const voiceActivityApiSecret = process.env.VOICE_ACTIVITY_API_SECRET
    || process.env.BOT_API_SECRET
    || process.env.BOT_API_TOKEN;
const HOUSE_POINT_VOICE_RATE = 2;
const HOUSE_POINT_DOUBLING_THRESHOLD = 10;
const MINIMUM_APPLICATION_AGE = 13;
const PRIVACY_REQUEST_TYPES = ['access', 'rectification', 'erasure', 'restriction', 'portability', 'objection', 'other'];
const PRIVACY_REQUEST_STATUSES = ['received', 'in_review', 'completed', 'declined'];
const TERMS_VERSION = '2026-11-14';
function shiftUtcMonths(date, months) {
    const shifted = new Date(Date.UTC(
        date.getUTCFullYear(),
        date.getUTCMonth() + months,
        1,
        date.getUTCHours(),
        date.getUTCMinutes(),
        date.getUTCSeconds(),
        date.getUTCMilliseconds()
    ));
    const lastDayOfShiftedMonth = new Date(Date.UTC(
        shifted.getUTCFullYear(),
        shifted.getUTCMonth() + 1,
        0
    )).getUTCDate();
    shifted.setUTCDate(Math.min(date.getUTCDate(), lastDayOfShiftedMonth));
    return shifted;
}
const PASSWORD_RESET_TOKEN_TTL_MINUTES = (() => {
    const parsed = Number(process.env.PASSWORD_RESET_TOKEN_TTL_MINUTES);
    if (!Number.isFinite(parsed)) return 20;
    return Math.max(5, Math.min(120, Math.floor(parsed)));
})();
function normalizeBotApiPath(value, fallback) {
    const candidate = String(value || '').trim();
    if (!candidate) return fallback;
    return candidate.startsWith('/') ? candidate : `/${candidate}`;
}
const passwordResetDmPath = normalizeBotApiPath(process.env.BOT_PASSWORD_RESET_DM_PATH, '/actions/direct-message');
const PASSWORD_RESET_DM_ROUTE_FALLBACKS = [
    '/actions/direct-message',
    '/actions/dm',
    '/admin/api/direct-message',
    '/admin/api/dm'
];
const passwordResetUrlBase = normalizePublicBaseUrl(
    process.env.PASSWORD_RESET_URL_BASE,
    { requireHttps: isProduction }
);
const LOA_PENDING_REMINDER_DAYS = (() => {
    const parsed = Number(process.env.LOA_PENDING_REMINDER_DAYS);
    if (!Number.isFinite(parsed)) return 3;
    return Math.max(1, Math.min(30, Math.floor(parsed)));
})();
const EVENT_ASSIGNMENT_REMINDER_HOURS = (() => {
    const parsed = Number(process.env.EVENT_ASSIGNMENT_REMINDER_HOURS);
    if (!Number.isFinite(parsed)) return 24;
    return Math.max(1, Math.min(168, Math.floor(parsed)));
})();

if (!mongoUri) {
    console.error('MONGODB_URI is not configured. Add it to the application environment variables.');
}

if (!dbname) {
    console.error('MONGODB_DATABASE is not configured. Add it to the application environment variables.');
}

if (!sessionSecret) {
    throw new Error('SESSION_SECRET is required in production. Configure it outside the repository.');
}

if (isProduction && !passwordResetUrlBase) {
    throw new Error('PASSWORD_RESET_URL_BASE is required in production. Configure an HTTPS origin outside the repository.');
}

if (isProduction && !mongoTlsEnabled && !allowInsecureMongo) {
    throw new Error('A TLS-enabled MongoDB connection is required in production. Use mongodb+srv, add tls=true, or set MONGODB_TLS=true.');
}

if (isProduction && !mongoTlsEnabled && allowInsecureMongo) {
    console.warn('WARNING: MongoDB TLS is disabled by explicit MONGODB_ALLOW_INSECURE=true. Configure MongoDB TLS and remove this setting as soon as possible.');
}

// SECURITY: DISABLE EXPRESS FINGERPRINTING
app.disable('x-powered-by');

// Hostinger terminates HTTPS at its reverse proxy.
// This allows express-session to recognise the original HTTPS request
// and set secure cookies correctly in production.
app.set('trust proxy', 1);

// SECURITY: OWASP SECURITY HEADERS & CONFIDENTIALITY CACHE CONTROL
app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('X-XSS-Protection', '0');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');

    // Never cache confidential management and user data in browser / proxy caches
    if (req.session?.loggedin || req.path.startsWith('/api/') || req.path === '/roster' || req.path === '/settings' || req.path === '/reports' || req.path === '/staff-activity' || req.path === '/analytics') {
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
        res.setHeader('Pragma', 'no-cache');
        res.setHeader('Expires', '0');
    }
    next();
});

// APP CONFIGURATION
const sessionStore = mongoUri && dbname
    ? MongoStore.create({
        mongoUrl: mongoUri,
        dbName: dbname,
        mongoOptions: {
            tls: mongoTlsEnabled
        },
        collectionName: 'sessions',
        ttl: 60 * 60 * 24
    })
    : undefined;

app.use(session({
    store: sessionStore,
    secret: sessionSecret,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        sameSite: 'lax',
        secure: process.env.NODE_ENV === 'production',
        maxAge: 1000 * 60 * 60 * 24
    }
}));

// RATE LIMITING FOR BRUTE FORCE PROTECTION (IN-MEMORY SLIDING WINDOW)
const rateLimits = new Map();

function checkRateLimit(key, maxAttempts = 10, windowMs = 15 * 60 * 1000) {
    const now = Date.now();
    const timestamps = (rateLimits.get(key) || []).filter(ts => now - ts < windowMs);
    rateLimits.set(key, timestamps);
    return timestamps.length < maxAttempts;
}

function recordRateLimitAttempt(key) {
    const timestamps = rateLimits.get(key) || [];
    timestamps.push(Date.now());
    rateLimits.set(key, timestamps);
}

function resetRateLimit(key) {
    rateLimits.delete(key);
}

// TIMING-SAFE STRING COMPARISON TO MITIGATE TIMING ATTACKS
function safeTimingCompare(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const bufA = Buffer.from(a, 'utf8');
    const bufB = Buffer.from(b, 'utf8');
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

function hashPasswordResetToken(token) {
    return crypto.createHash('sha256').update(token).digest('hex');
}

function buildPasswordResetLink(_req, rawToken) {
    if (!passwordResetUrlBase) return '';
    return `${passwordResetUrlBase}/reset-password?token=${encodeURIComponent(rawToken)}`;
}

function isValidPasswordResetToken(token) {
    return /^[a-f0-9]{64}$/i.test((token || '').toString().trim());
}

app.use((req, res, next) => {
    if (req.path.startsWith('/uploads/check-ins/') || req.path.startsWith('/uploads/bingo/')) return next();
    express.static(path.join(__dirname, 'public'))(req, res, next);
});

app.set('views', path.join(__dirname, 'views'));
app.set('view engine', 'ejs');
app.disable('view cache');

// MIDDLEWARE
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));
app.use(flash());

// FORM WRITES ARE THE PRIMARY LIVE-UPDATE SIGNAL. This works even when the
// MongoDB deployment does not support change streams.
app.use((req, res, next) => {
    res.on('finish', () => {
        if (
            ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)
            && req.path !== '/login'
            && req.path !== '/api/presence'
            && res.statusCode < 400
        ) {
            broadcastDataUpdate('app');
        }
    });
    next();
});

// DATABASE STATE
let db = null;
let mongoClient = null;
let isDatabaseReady = false;
let shuttingDown = false;
let connectPromise = null;
let reconnectTimer = null;
let httpServer = null;
let shutdownPromise = null;
let io = null;
let liveChangeStreams = [];

function broadcastDataUpdate(collection) {
    io?.emit('data-updated', { collection });
}

async function createNotification(recipientId, title, text, href) {
    if (!db || !recipientId) return;
    await db.collection('notifications').insertOne({
        recipientId,
        title,
        text,
        href,
        readAt: null,
        createdAt: new Date().toISOString()
    });
}

function startLiveUpdates() {
    if (!db || liveChangeStreams.length) return;

    const watchedCollections = ['users', 'settings', 'rosterPlans', 'scheduledEvents'];
    liveChangeStreams = watchedCollections.map((collection) => {
        const pipeline = collection === 'users'
            ? [{ $match: { 'updateDescription.updatedFields.lastSeen': { $exists: false } } }]
            : [];
        const changeStream = db.collection(collection).watch(pipeline);

        changeStream.on('change', () => broadcastDataUpdate(collection));
        changeStream.on('error', (error) => {
            console.error(`Live update stream failed for ${collection}:`, error.message);
            liveChangeStreams = liveChangeStreams.filter((stream) => stream !== changeStream);
        });

        return changeStream;
    });
}

// REFRESH LIVE ACCOUNT AUTHORIZATION SO ROLE CHANGES APPLY IMMEDIATELY.
app.use(async (req, res, next) => {
    res.locals.currentYear = new Date().getFullYear();
    res.locals.currentPath = req.path;
    res.locals.serializeForInlineScript = serializeForInlineScript;
    res.locals.notifications = [];
    res.locals.checkInAccess = false;
    res.locals.checkInReadAccess = Boolean(req.session.loggedin);
    res.locals.pagePermissions = {};
    res.locals.archivedPages = [];
    res.locals.canViewPage = (pageKey) => canViewPage(
        req,
        pageKey,
        res.locals.pagePermissions,
        res.locals.archivedPages
    );
    res.locals.halloweenEnabled = false;
    res.locals.christmasEnabled = false;
    res.locals.seasonalTheme = 'none';
    if (isDatabaseReady && db && req.session.loggedin && req.session.currentuser) {
        try {
            const user = await db.collection('users').findOne(
                { 'login.discordId': req.session.currentuser },
                { projection: { accountType: 1, isDeveloper: 1, displayName: 1, discordUser: 1, avatarUrl: 1, 'login.discordId': 1 } }
            );
            if (!user) {
                req.session.loggedin = false;
                req.session.currentuser = null;
                req.session.accountType = null;
                req.session.isDeveloper = false;
                delete req.session.previewOriginalAccountType;
                delete req.session.previewOriginalIsDeveloper;
                delete req.session.previewAsNonAdmin;
            } else if (req.session.previewAsNonAdmin) {
                req.session.previewOriginalAccountType = user.accountType || 'Tired Esquire';
                req.session.previewOriginalIsDeveloper = Boolean(user.isDeveloper);
            } else {
                req.session.accountType = user.accountType || 'Tired Esquire';
                req.session.isDeveloper = Boolean(user?.isDeveloper);
            }
            res.locals.navUser = user ? {
                displayName: user.displayName || user.discordUser || user.login.discordId,
                avatarUrl: user.avatarUrl || null,
                discordId: user.login.discordId
            } : null;
        } catch (error) {
            console.error('Account authorization refresh failed:', error.message);
            return res.status(503).send('We could not verify your account access. Please try again shortly.');
        }
    }

    res.locals.success_msg = req.flash('success_msg');
    res.locals.error_msg = req.flash('error_msg');
    res.locals.loggedin = req.session.loggedin;
    res.locals.currentuser = req.session.currentuser;
    res.locals.userType = req.session.isDeveloper ? 'Realm God' : req.session.accountType;
    res.locals.userIsDeveloper = Boolean(req.session.isDeveloper);
    res.locals.developerPreviewMode = Boolean(req.session.previewAsNonAdmin);
    res.locals.navUser = res.locals.navUser || null;
    res.locals.maintenanceActive = false;

    if (isDatabaseReady && db) {
        try {
            const currentSettings = await getSettings();
            res.locals.pagePermissions = currentSettings.pageAccess || {};
            res.locals.archivedPages = Array.isArray(currentSettings.archivedPages) ? currentSettings.archivedPages : [];
            res.locals.halloweenEnabled = Boolean(currentSettings.halloween?.enabled);
            res.locals.christmasEnabled = Boolean(currentSettings.christmas?.enabled);
            res.locals.seasonalTheme = res.locals.christmasEnabled
                ? 'christmas'
                : (res.locals.halloweenEnabled ? 'halloween' : 'none');
            res.locals.maintenanceActive = Boolean(currentSettings?.maintenance?.enabled);
            res.locals.maintenanceMessage = currentSettings?.maintenance?.message || 'The website is currently undergoing scheduled maintenance. Please check back soon.';
        } catch {
            // Non-blocking fallback
        }
    }
    next();
});

// MAINTENANCE MODE MIDDLEWARE
app.use(async (req, res, next) => {
    // Always allow static files, health checks, login/auth pages, logout, and external webhook ingestion
    const bypassedPaths = ['/health', '/logout', '/login', '/index', '/terms', '/terms/accept', '/privacy', '/privacy-requests', '/api/v1/auth/accept-terms', '/forgot-password', '/reset-password', '/event-feedback', '/staff-application', '/api/applications/webhook', '/api/internal/voice-sessions', '/developer-preview/stop'];
    if (bypassedPaths.includes(req.path) || req.path.startsWith('/privacy-requests/') || req.path.startsWith('/css') || req.path.startsWith('/scripts') || req.path.startsWith('/assets') || req.path.startsWith('/uploads')) {
        return next();
    }

    if (!isDatabaseReady || !db) return next();

    try {
        const settings = await getSettings();
        const isMaintenance = Boolean(settings?.maintenance?.enabled);

        if (!isMaintenance) {
            return next();
        }

        // God roles (Mr. Sandman, Realm God) and Developers can bypass maintenance mode
        const canBypass = Boolean(req.session.isDeveloper) || GOD_ROLES.includes(req.session.accountType);
        if (canBypass) {
            return next();
        }

        // Handle AJAX/API requests with a JSON 503 response
        if (req.xhr || req.headers['x-requested-with'] === 'XMLHttpRequest' || req.path.startsWith('/api/')) {
            return res.status(503).json({ error: 'Website is in maintenance mode.' });
        }

        // Render the maintenance view for regular users and guests
        return res.status(503).render('pages/maintenance', {
            message: settings.maintenance?.message
        });
    } catch (error) {
        console.error('Maintenance middleware error:', error.message);
        next();
    }
});

// FIRE-AND-FORGET PRESENCE PING SO OTHER USERS CAN SEE WHO IS ONLINE
app.use((req, res, next) => {
    if (isDatabaseReady && db && req.session.loggedin && req.session.currentuser) {
        db.collection('users').updateOne(
            { 'login.discordId': req.session.currentuser },
            { $set: { lastSeen: new Date() } }
        ).catch((error) => console.error('Presence update failed:', error.message));
    }
    next();
});

// SUSPENDED ACCOUNTS CANNOT CONTINUE USING AN ACTIVE SESSION.
app.use(async (req, res, next) => {
    const termsBypassedPaths = ['/logout', '/terms', '/terms/accept', '/privacy', '/privacy-requests', '/api/v1/auth/login', '/api/v1/auth/logout', '/api/v1/auth/accept-terms'];
    const termsBypassedStatic = ['/css', '/scripts', '/assets', '/uploads'];
    if (!isDatabaseReady || !db || !req.session.loggedin || !req.session.currentuser) return next();

    try {
        const user = await db.collection('users').findOne(
            { 'login.discordId': req.session.currentuser },
            { projection: { suspended: 1, 'termsAcceptance.version': 1 } }
        );

        if (user?.suspended) {
            req.session.loggedin = false;
            req.session.currentuser = null;
            req.session.accountType = null;
            req.session.isDeveloper = false;
            req.flash('error_msg', 'Your account has been suspended. Please contact management.');
            return res.redirect('/');
        }

        const termsAccepted = user?.termsAcceptance?.version === TERMS_VERSION;
        req.session.termsAcceptedVersion = termsAccepted ? TERMS_VERSION : null;
        res.locals.termsAccepted = termsAccepted;
        if (
            !termsAccepted
            && !termsBypassedPaths.includes(req.path)
            && !req.path.startsWith('/privacy-requests/')
            && !termsBypassedStatic.some((prefix) => req.path.startsWith(prefix))
        ) {
            if (req.path.startsWith('/api/')) {
                return res.status(403).json({
                    error: 'You must accept the current Terms of Service before using this account.',
                    termsAcceptanceRequired: true,
                    termsUrl: '/terms',
                    acceptTermsUrl: '/api/v1/auth/accept-terms'
                });
            }
            req.flash('error_msg', 'Please review and accept the Terms of Service before continuing.');
            return res.redirect('/terms');
        }
    } catch (error) {
        console.error('Account access status check failed:', error);
        return res.status(503).send('We could not verify your account requirements. Please try again shortly.');
    }

    next();
});

// ACCOUNTS MARKED BY MANAGEMENT MUST CHANGE THEIR PASSWORD BEFORE CONTINUING.
app.use(async (req, res, next) => {
    const bypassedPaths = ['/account', '/change-password', '/logout'];
    const bypassedStatic = ['/css', '/scripts', '/assets', '/uploads'];

    if (
        !isDatabaseReady
        || !db
        || !req.session.loggedin
        || !req.session.currentuser
        || bypassedPaths.includes(req.path)
        || bypassedStatic.some((prefix) => req.path.startsWith(prefix))
    ) {
        return next();
    }

    try {
        const user = await db.collection('users').findOne(
            { 'login.discordId': req.session.currentuser },
            { projection: { mustResetPassword: 1 } }
        );

        if (!user?.mustResetPassword) return next();

        if (req.path.startsWith('/api/')) {
            return res.status(403).json({
                error: 'Password reset required before using this account.'
            });
        }

        req.flash('error_msg', 'Please change your password before continuing.');
        return res.redirect('/account');
    } catch (error) {
        console.error('Password reset requirement check failed:', error.message);
        return next();
    }
});

function requireDatabase(req, res, next) {
    if (shuttingDown || !isDatabaseReady || !db) {
        return res.status(503).send('Database is temporarily unavailable. Please try again shortly.');
    }
    next();
}

// DEVELOPER PREVIEW MODE
app.post('/developer-preview/start', (req, res) => {
    if (!req.session.loggedin || (!req.session.isDeveloper && !GOD_ROLES.includes(req.session.accountType))) {
        return res.status(403).send('Developer preview mode is only available to developers and Realm Gods.');
    }

    req.session.previewOriginalAccountType = req.session.accountType;
    req.session.previewOriginalIsDeveloper = Boolean(req.session.isDeveloper);
    req.session.previewAsNonAdmin = true;
    req.session.accountType = 'Tired Esquire';
    req.session.isDeveloper = false;
    res.redirect(req.get('Referrer') || '/dashboard');
});

app.post('/developer-preview/stop', (req, res) => {
    if (!req.session.loggedin || !req.session.previewAsNonAdmin) {
        return res.redirect('/dashboard');
    }

    req.session.accountType = req.session.previewOriginalAccountType || req.session.accountType;
    req.session.isDeveloper = Boolean(req.session.previewOriginalIsDeveloper);
    delete req.session.previewOriginalAccountType;
    delete req.session.previewOriginalIsDeveloper;
    delete req.session.previewAsNonAdmin;
    res.redirect(req.get('Referrer') || '/dashboard');
});

// ROLES ALLOWED TO MANAGE STRIKES, ATTENDANCE, AND LOA APPROVALS
const MANAGEMENT_ROLES = ['Mr. Sandman', 'Realm God', 'Drowsy Defender', 'Dreamy Defender'];
const GOD_ROLES = ['Mr. Sandman', 'Realm God'];
const DISCORD_CHANNEL_VIEWER_ID = '404371787606917140';
const PAGE_PERMISSION_OPTIONS = [
    { key: 'dashboard', path: '/dashboard', apiPath: '/api/v1/dashboard', label: 'Dashboard' },
    { key: 'roster', path: '/roster', apiPath: '/api/v1/roster', label: 'Roster' },
    { key: 'events', path: '/events', apiPath: '/api/v1/events', label: 'Events' },
    { key: 'brackets', path: '/brackets', label: 'Brackets' },
    { key: 'house-points', path: '/house-points', label: 'House Points' },
    { key: 'bingo', path: '/bingo', apiPath: '/api/v1/bingo', label: 'Bingo' },
    { key: 'loa', path: '/loa', apiPath: '/api/v1/loa', label: 'LOA' },
    { key: 'feedback', path: '/feedback', apiPath: '/api/v1/feedback', label: 'Feedback' },
    { key: 'staff-guidelines', path: '/staff-guidelines', apiPath: '/api/v1/guidelines', label: 'Staff Guidelines' },
    { key: 'community-host-guidelines', path: '/community-host-guidelines', label: 'Community Host Guidelines' },
    { key: 'higher-guidelines', path: '/higher-guidelines', label: 'Higher Guidelines' },
    { key: 'applications', path: '/applications', label: 'Applications' },
    { key: 'appeals', path: '/appeals', apiPath: '/api/v1/appeals', label: 'Strike Appeals' },
    { key: 'check-ins', path: '/check-ins', label: 'Check-ins' },
    { key: 'loa-history', path: '/loa/history', label: 'LOA History' },
    { key: 'roster-planner', path: '/roster-planner', label: 'Roster Planner' },
    { key: 'reports', path: '/reports', apiPath: '/api/v1/reports', label: 'Reports' },
    { key: 'staff-activity', path: '/staff-activity', label: 'Staff Activity' },
    { key: 'analytics', path: '/analytics', label: 'Server Analytics' },
    { key: 'audit-log', path: '/audit-log', apiPath: '/api/v1/audit-log', label: 'Audit Log' },
    { key: 'changelog', path: '/changelog', apiPath: '/api/v1/changelog', label: 'Changelog' },
    { key: 'footprint', path: '/footprint', label: 'Digital Footprint' },
    { key: 'discord-channels', path: '/discord-channels', label: 'Discord Channels' },
    { key: 'bot', path: '/bot', apiPath: '/api/v1/bot', label: 'Discord Bot' },
    { key: 'privacy-requests', path: '/privacy-requests', label: 'Privacy Requests' },
    { key: 'notifications', path: '/notifications', label: 'Notifications' },
    { key: 'account', path: '/account', apiPath: '/api/v1/account', label: 'Account' },
    { key: 'settings', path: '/settings', apiPath: '/api/v1/settings', label: 'Settings' }
];
const ARCHIVABLE_PAGE_OPTIONS = PAGE_PERMISSION_OPTIONS.filter((page) => page.key !== 'settings');
const hasManagementAccess = (req) => MANAGEMENT_ROLES.includes(req.session.accountType) || Boolean(req.session.isDeveloper);
const hasGodAccess = (req) => GOD_ROLES.includes(req.session.accountType) || Boolean(req.session.isDeveloper);
const hasBracketAccess = (req) => Boolean(req.session.loggedin && req.session.currentuser);
const hasDiscordChannelViewerAccess = (req) => !req.session.previewAsNonAdmin && req.session.currentuser === DISCORD_CHANNEL_VIEWER_ID;
const hasCheckInAccess = (req, settings) => hasGodAccess(req) || (settings.checkInAccessUserIds || []).includes(req.session.currentuser);
const canViewPage = (req, pageKey, pagePermissions = {}, archivedPages = []) => canViewPageForUser({
    isGod: hasGodAccess(req),
    pageKey,
    accountType: req.session.accountType,
    pagePermissions,
    archivedPages
});
const getPagePermissionKey = (requestPath) => PAGE_PERMISSION_OPTIONS
    .slice()
    .sort((a, b) => Math.max(b.path.length, b.apiPath?.length || 0) - Math.max(a.path.length, a.apiPath?.length || 0))
    .find((page) => [page.path, page.apiPath].filter(Boolean).some((basePath) => (
        requestPath === basePath || requestPath.startsWith(`${basePath}/`)
    )))?.key;
const canViewCheckIn = (req, checkIn) => {
    if (checkIn.visibility === 'gods') return hasGodAccess(req);
    if (checkIn.visibility === 'staff') return (checkIn.visibleUserIds || []).includes(req.session.currentuser) || hasGodAccess(req);
    return Boolean(req.session.loggedin);
};
const hasFeedbackManagementAccess = (req) => hasGodAccess(req);
const rankOrder = ['Mr. Sandman', 'Realm God', 'Drowsy Defender', 'Dreamy Defender', 'Dreamland Guard', 'Nighty Knights', 'Tired Esquire'];
const getRankChangeType = (oldRank, newRank) => rankOrder.indexOf(newRank) < rankOrder.indexOf(oldRank) ? 'promotion' : 'demotion';

// APPLY OPTIONAL PAGE ALLOWLISTS TO BOTH NAVIGATION TARGETS AND DIRECT REQUESTS.
app.use(async (req, res, next) => {
    if (!req.session.loggedin || !isDatabaseReady || !db) return next();

    const pageKey = getPagePermissionKey(req.path);
    if (!pageKey || hasGodAccess(req)) return next();

    try {
        const settings = await getSettings();
        if (canViewPage(req, pageKey, settings.pageAccess || {}, settings.archivedPages || [])) return next();

        if (req.path.startsWith('/api/')) {
            return res.status(403).json({ success: false, error: 'You do not have permission to view this page.' });
        }
        return res.status(403).send('You do not have permission to view this page.');
    } catch (error) {
        console.error('Page permission check failed:', error.message);
        return next(error);
    }
});
const CHANGELOG_ENTRIES = [
    {
        date: '2026-12-29',
        title: 'Matching pop-ups across the site',
        changes: [
            'Confirmation, warning and link pop-ups now use the site design instead of the plain browser boxes.',
            'The profile background crop and required password change pop-ups match the same style.'
        ]
    },
    {
        date: '2026-12-29',
        title: 'New layout for event brackets',
        changes: [
            'Brackets are picked from a row of buttons, giving the bracket itself the full page width.',
            'Creating a bracket now happens in a pop-up.',
            'Round robin and group brackets are now labelled correctly.'
        ]
    },
    {
        date: '2026-12-29',
        title: 'New layout for the events schedule',
        changes: [
            'Events are shown as a list with a date box, with past events tucked away underneath.',
            'Scheduling and editing now happen in pop-ups instead of a form beside the list.',
            'Pop-up events now show their times in Eastern Time like other events.',
            'Fixed: editing a pop-up event no longer shifts its start and end times.'
        ]
    },
    {
        date: '2026-12-29',
        title: 'New layout for the feedback page',
        changes: [
            'A smaller send box, with staff and event feedback shown as cards side by side.',
            'Management can see how much feedback is new, reviewed or resolved at a glance.'
        ]
    },
    {
        date: '2026-12-29',
        title: 'New layout for the weekly report',
        changes: [
            'The week\u2019s figures are in one row of boxes, with the details in a grid underneath.',
            'Dates are easier to read and the saved report you are viewing is highlighted.',
            'This week now takes you back to the current week.'
        ]
    },
    {
        date: '2026-12-29',
        title: 'Tidier roster actions',
        changes: [
            'The Actions menu is a cleaner list, with Delete set apart, and it is no longer cut off on lower rows.',
            'Strikes, Edit, Promote, Demote and Delete have matching pop-ups that show who you are changing.',
            'Add User and Add Host use the same layout, with related fields grouped together.'
        ]
    },
    {
        date: '2026-12-29',
        title: 'New look for roster profiles',
        changes: [
            'Staff profile pop-ups now have a banner, rank, house and shift tags, and boxed details.',
            'Profile, Badges and Timeline are on separate tabs, so there is much less scrolling.'
        ]
    },
    {
        date: '2026-12-29',
        title: 'Simpler account page',
        changes: [
            'Your account is split into Profile, Badges, Attendance and Account Settings, using tabs under your name.',
            'Picture, background and password changes are now under Account Settings.',
            'Your picture now overlaps a full-width profile banner, and grey text is easier to read.'
        ]
    },
    {
        date: '2026-12-29',
        title: 'Tidier top of the staff roster',
        changes: [
            'The roster heading is simpler and the staff counts sit in plain boxes.',
            'Attendance boxes no longer look ticked when they are not.'
        ]
    },
    {
        date: '2026-12-29',
        title: 'Tidier check-ins and LOA pages',
        changes: [
            'Check-ins and Leave of Absence now have the same side menu as Settings and show one section at a time.',
            'The LOA menu shows how many requests are pending and how many people are away.',
            'Both pages now show a confirmation or error message after you submit something.'
        ]
    },
    {
        date: '2026-12-29',
        title: 'Tidier privacy requests page',
        changes: [
            'Privacy & Data Requests now has the same side menu as Settings and shows one section at a time.',
            'The menu shows how many requests are waiting for review or need a data copy.'
        ]
    },
    {
        date: '2026-12-29',
        title: 'Tidier Discord bot page',
        changes: [
            'The Discord Bot page now has the same side menu as Settings and shows one section at a time.',
            'Replaced the six summary boxes with a short bot status at the top of the menu.'
        ]
    },
    {
        date: '2026-12-29',
        title: 'Tidier settings',
        changes: [
            'Settings now has a side menu and shows one section at a time.',
            'Password resets and reset requests moved into their own section.',
            'Page access and hidden pages are now one compact table with a single save button.'
        ]
    },
    {
        date: '2026-12-29',
        title: 'Simpler dashboard',
        changes: [
            'Removed the dashboard shortcuts and swapped the large management section for a small "Waiting for you" card.',
            'The dashboard now fits on a computer screen with much less scrolling.',
            'Fixed the Management menu closing when moving the mouse into it.',
            'Dreamy Defenders now see Higher Guidelines and the main management pages in the menu.',
            'Coloured status text is now easier to read.'
        ]
    },
    {
        date: '2026-12-29',
        title: 'Redesigned maintenance page',
        changes: ['The maintenance page now matches the new login design, with a button to check whether the site is back.']
    },
    {
        date: '2026-12-29',
        title: 'Refreshed login page restored',
        changes: ['Brought back the refreshed two-panel login page design.']
    },
    {
        date: '2026-12-29',
        title: 'Splash screen, maintenance page, and plainer design',
        changes: ['Restored the welcome splash screen, fixed the maintenance page not appearing at the main address, and simplified the login page and dashboard design.']
    },
    {
        date: '2026-12-29',
        title: '2027 website refresh',
        changes: ['Refreshed the login and dashboard experience, reorganized navigation, improved accessibility and page metadata, and introduced a shared footer with an automatic copyright year.']
    },
    {
        date: '2026-12-17',
        title: 'Security hardening for accounts, roster data, and password recovery',
        changes: ['Restricted roster account creation to authorized management roles, required explicit strong passwords and valid configured ranks, prevented existing accounts from being overwritten, safely serialized roster data embedded in scripts, required a configured public origin for password-reset links, and now refreshes account roles on every authenticated request.']
    },
    {
        date: '2026-11-15',
        title: 'Archived House Points hidden from rosters',
        changes: ['When House Points is archived, both roster layouts and the roster API omit house assignments and points while preserving existing values for future restoration.']
    },
    {
        date: '2026-11-15',
        title: 'Pages can be archived from Settings',
        changes: ['Gods and Developers can hide selected pages from regular users and restore them later without deleting their data.']
    },
    {
        date: '2026-11-15',
        title: 'Staff activity history and reporting accuracy improved',
        changes: ['Staff activity now supports 7-, 14-, 30-, and 90-day Eastern-time windows, keeps live presence separate from completed history, clips session totals to the selected period, filters to configured staff ranks, and shows the latest session-report delivery.']
    },
    {
        date: '2026-11-15',
        title: 'Event planning toolkit added',
        changes: ['Managers can organize event preparation tasks, assign them to staff, reuse saved checklist templates, and record event close-out notes. Assigned staff can view and complete only their own event tasks.']
    },
    {
        date: '2026-11-14',
        title: 'Automatic personal data exports added',
        changes: ['Gods and Developers can prepare an access-request export without writing a response; requesters receive a private portal download and linked file downloads.']
    },
    {
        date: '2026-11-14',
        title: 'Terms of Service added',
        changes: ['Added a responsive, themed Terms of Service page and recorded active-account acceptance before portal and API access.']
    },
    {
        date: '2026-11-14',
        title: 'Privacy controls and retention baseline added',
        changes: ['Added a public privacy notice, in-app privacy request tracking, a 13+ application age gate, and scheduled cleanup for defined application, activity, security, and closed-account records.']
    },
    {
        date: '2026-11-14',
        title: 'DM probe diagnostics improved',
        changes: ['Forgot-password DM probes now report clearer Bot API failures and can retry common DM endpoint routes when the configured path is unavailable.']
    },
    {
        date: '2026-11-14',
        title: 'Voice activity channels configurable',
        changes: ['Management can choose which voice channels count toward staff activity hours and future automatic house-point awards using a multi-select channel picker populated from all bot-visible voice channels.']
    },
    {
        date: '2026-11-14',
        title: 'Expanded staff direct-message alerts',
        changes: ['DrowsyBot now sends account security DMs (password changes, suspension status updates, and new login IP alerts), strike and appeal decision DMs, event assignment/update/cancellation and pre-event reminder DMs, and pending LOA review reminders after a configurable delay.']
    },
    {
        date: '2026-11-14',
        title: 'LOA and rank change DMs added',
        changes: ['DrowsyBot now sends direct-message reminders when approved LOAs start and end, plus direct notifications when staff are promoted or demoted.']
    },
    {
        date: '2026-11-14',
        title: 'Discord forgot-password recovery added',
        changes: ['Staff can now request a secure password-reset link from the login screen. The link is delivered through DrowsyBot Discord direct messages, uses a short-lived single-use token, and signs out active sessions once the password is changed.']
    },
    {
        date: '2026-11-11',
        title: 'Staff point and moderation references added',
        changes: ['Staff Activity now publishes the house point earning rules, while the Staff Guidelines page contains the editable moderation handbook and mute starting points. Completed tracked voice time can automatically award house points, including the approved multiplier for staff already at 10 points. The Staff Guidelines page now has a clearer handbook layout with responsive tables, command examples, and dark-mode styling.']
    },
    {
        date: '2026-10-30',
        title: 'Dark mode coverage and contrast improved',
        changes: ['Dark mode now applies consistent surfaces, controls, dialogs, tables, editors, cards, and feedback states across the website, with improved contrast for configurable roster colors.']
    },
    {
        date: '2026-10-30',
        title: 'Dark mode added',
        changes: ['Staff can now switch the website between light and dark mode from the account menu. The preference is saved on their device and applies across the site.']
    },
    {
        date: '2026-10-30',
        title: 'Server analytics dashboard added',
        changes: ['Added a privacy-preserving Server Analytics dashboard with selectable history ranges, daily charts, community activity metrics, game activity, member movement, and queue insights powered by DrowsyBot.']
    },
    {
        date: '2026-10-30',
        title: 'Staff activity history windows added',
        changes: ['Staff Activity now supports 7-day and 14-day history windows, including daily totals for days with no recorded activity.']
    },
    {
        date: '2026-10-28',
        title: 'Forced password reset flow fixed',
        changes: ['Staff members required to reset their password can now set and confirm a new password without re-entering the old password, while standard password changes continue to verify the current password.']
    },
    {
        date: '2026-10-28',
        title: 'Role-based page access controls added',
        changes: ['Gods and Developers can now restrict individual pages to selected staff ranks. Navigation links, direct page requests, and supported API endpoints enforce the same access rules while privileged users retain an override.']
    },
    {
        date: '2026-10-28',
        title: 'Halloween and Christmas themes added',
        changes: ['Gods and Developers can enable a manual Halloween or Christmas theme from Settings. The themes are mutually exclusive, include seasonal login styling, and let visitors disable animated effects on their own device.']
    },
    {
        date: '2026-10-28',
        title: 'Seasonal falling effects refined',
        changes: ['Halloween bats, ghosts, leaves, and pumpkins now use varied drifting paths, while Christmas snow, gifts, trees, and sparkles use layered speeds, sizes, and fade timing.']
    },
    {
        date: '2026-10-28',
        title: 'Deleted account strike history preserved',
        changes: ['When a staff account is deleted, its strikes are retained securely and restored automatically if the same Discord account is added back to the roster.']
    },
    {
        date: '2026-10-25',
        title: 'Event brackets added',
        changes: ['Events can now have editable brackets with multiple formats and match types, participant management, fullscreen viewing, streaming mode, responsive scaling, live state polling, and loading feedback.']
    },
    {
        date: '2026-10-25',
        title: 'Staff activity tracking added',
        changes: ['Management can now review completed voice activity sessions, live session totals, participant details, and automatically refreshed activity data.']
    },
    {
        date: '2026-10-24',
        title: 'Bulk password reset management added',
        changes: ['Authorized management users can select staff accounts from Settings and require password changes at their next sign-in without exposing or generating passwords in the portal.']
    },
    {
        date: '2026-11-15',
        title: 'Invite whitelist removals now persist',
        changes: ['Invite whitelist updates now survive bot restarts, and an empty live whitelist no longer falls back to stale entries.']
    },
    {
        date: '2026-10-24',
        title: 'Host management added',
        changes: ['Authorized staff can add and remove event hosts, with host assignments now visible from roster and event views.']
    },
    {
        date: '2026-10-24',
        title: 'MongoDB session security options added',
        changes: ['MongoDB session storage now supports explicit TLS configuration and a clearly opt-in insecure connection override for environments that require it.']
    },
    {
        date: '2026-10-23',
        title: 'Discord presence indicators added',
        changes: ['Roster profiles now show Discord presence details and channel links when available, with clearer avatar and status presentation.']
    },
    {
        date: '2026-10-23',
        title: 'Event history and timezone display improved',
        changes: ['Event history details can now be opened in a dedicated view, and event times are consistently handled and displayed in Eastern Time.']
    },
    {
        date: '2026-10-23',
        title: 'House points can be awarded to multiple staff',
        changes: ['The house points award form now supports selecting multiple staff members in one action.']
    },
    {
        date: '2026-10-23',
        title: 'Mobile REST API foundation added',
        changes: ['Added authenticated API endpoints for login, account data, roster management, and core management portal data.']
    },
    {
        date: '2026-10-16',
        title: 'Bingo administration improved',
        changes: ['The Bingo board now includes an improved management tracker and calculates total rewards for configured goals.']
    },
    {
        date: '2026-09-13',
        title: 'Dashboard refresh loop fixed',
        changes: ['Presence heartbeats no longer trigger shared live-update refresh events, preventing repeated dashboard refreshes.']
    },
    {
        date: '2026-09-13',
        title: 'Roster updates now apply live',
        changes: ['Existing roster rows and summary counts now update in the background without refreshing the page or clearing active filters and attendance selections.']
    },
    {
        date: '2026-09-13',
        title: 'Idle presence indicator added',
        changes: ['Online users now show an orange status dot after five minutes without activity and return to green when active again, without requiring a page refresh.']
    },
    {
        date: '2026-09-08',
        title: 'Account profile backgrounds added',
        changes: ['Members can now upload a personal background image for their account profile.']
    },
    {
        date: '2026-09-08',
        title: 'Profile backgrounds added to the dashboard',
        changes: ['The dashboard welcome panel now displays each member\'s selected profile background.']
    },
    {
        date: '2026-09-08',
        title: 'Roster planner exclusion is now non-destructive',
        changes: ['The planner exclusion drop zone now removes staff only from the selected future roster plan without deleting their account.']
    },
    {
        date: '2026-09-07',
        title: 'Invite whitelist now reads live bot state',
        changes: ['The management bot page now loads invite whitelist IDs from the live bot API, with the local file retained as a fallback.']
    },
    {
        date: '2026-09-07',
        title: 'Invite whitelist now shows staff names',
        changes: ['The Discord bot control panel now resolves whitelisted Discord IDs to staff names while retaining the ID for verification.']
    },
    {
        date: '2026-09-07',
        title: 'Roster planner staff removal drop zone added',
        changes: ['Authorized roster managers can drag a planner staff card into a confirmation drop zone to remove that account from staff.']
    },
    {
        date: '2026-09-07',
        title: 'Roster action labels clarified',
        changes: ['Added text labels to the roster action dropdown, including the corrected Strikes label.']
    },
    {
        date: '2026-09-07',
        title: 'Roster actions grouped into a dropdown',
        changes: ['Grouped per-user roster actions into a compact dropdown while keeping the roster reset control unchanged.']
    },
    {
        date: '2026-09-06',
        title: 'House points reset tool added',
        changes: ['Managers can reset all current house points to zero and automatically publish a bulletin-board announcement.']
    },
    {
        date: '2026-09-06',
        title: 'Persistent notifications inbox added',
        changes: ['Added a notification inbox with stored history, unread counts, and mark-as-read controls for personal updates.']
    },
    {
        date: '2026-09-06',
        title: 'House points awards updated',
        changes: ['Removed the automatic doubling of house points for users with more than 10 points.']
    }
];

const DEFAULT_STAFF_GUIDELINES_HTML = `
<h1>Staff Guidelines</h1>
<p><strong>Updated:</strong> 11 November 2026</p>
<hr>
<h2>Higher Ups Team</h2>
<ul>
    <li><strong>mr.smoothie (smooth)</strong> - Owner and Discord Partner</li>
</ul>
<h2>Drowsy Mission Statement</h2>
<p>We are not here to just sing along to a track; we are here to own the stage. We are a global, boundary-pushing Performing Arts community built for creators who refuse to be boxed in. From vocal powerhouses and instrumentalists to theatrical acts and live performance, this is a space to collaborate, experiment, and share your craft with the world. If you have a talent, we have the spotlight.</p>
<h2>Our Top Three</h2>
<ol>
    <li><strong>Community First, Always:</strong> We prioritize a vibrant, safe, and genuinely fun environment above everything else. A great performance starts with a supportive audience.</li>
    <li><strong>Fearless Expression:</strong> We champion camaraderie over competition. This is a judgment-free zone designed to lift each other up and inspire everyone to take the stage.</li>
    <li><strong>Integrity-Driven Growth:</strong> We grow organically and authentically. No cheap gimmicks, no shady tactics - just real community, talent, and honest connection.</li>
</ol>
<h2>House Points (Brownie Points)</h2>
<p>Our Staff Team has three houses run by the Owner and two Gods of the server. When you join the staff team you will be issued a house, which you can check in the Drowsy Vocals Staff Roster.</p>
<ul>
    <li>Each week your house competes to earn House Points for good deeds such as welcoming members, bumping the server, or hosting open mics in Shy Stage.</li>
    <li>Tracked voice activity earns <strong>2 House Points per completed accumulated hour</strong>. DrowsyBot records qualifying non-AFK voice sessions, so an administrator does not need to be online at the time.</li>
    <li>Voice minutes carry across channel changes. Sessions shorter than one minute and AFK-channel time do not count.</li>
    <li>When an account already has 10 or more House Points, positive awards are doubled. For example, a 2-point award becomes 4 points.</li>
    <li>Other House Point awards must be recorded with a clear reason in the House Points log.</li>
    <li>At the end of the week, the house with the most points wins the House Cup and takes home $75,000 Casino Cash for the in-server casino.</li>
    <li>House Points can be given for good deeds and taken for bad behaviour.</li>
</ul>
<h2>Staff Responsibilities</h2>
<h3>Tired Esquire (Trial Moderator)</h3>
<p>This is a trainee position and a helper role within voice and text channels. Use de-escalation tactics first and report further assistance to your direct higher-up, such as a Knight or supervisor. Watch text channels and voice channels for bad behaviour. You may move users between channels and disconnect them if needed. Your commands include <code>-warn</code>, <code>-mute</code>, and <code>-kick</code>.</p>
<h3>Nighty Knight (Moderator)</h3>
<p>Knights are moderators who can decide whether a user should be muted. Report continuous rule-breaking to a supervisor after you have done everything you can as a Knight. Help keep text channels and voice channels free from trolling and drama.</p>
<h3>Dreamland Guard (Supervisor)</h3>
<p>Guards supervise front-line staff, provide direct guidance to Squires and Knights, and have authority to issue bans and host events autonomously. Use an objective, non-biased approach to conflict resolution and ensure moderation actions are consistent, justified, and professional.</p>
<h3>Dreamy Defender (Admin)</h3>
<p>Drowsy Defenders are the administrative backbone of Drowsy Vocals. Beyond moderation, you manage staff rostering, human resources, staff mentorship, and strategic event scheduling. You oversee the staff hierarchy and help keep the community active, healthy, and compliant.</p>
<h2>Staff Guidelines</h2>
<ul>
    <li><strong>All staff are representatives of the server:</strong> When you are online within Drowsy Vocals, and around other servers on Discord, you represent Drowsy Vocals whether you make it apparent or not. Act accordingly and maintain professionalism.</li>
    <li><strong>Help moderate members:</strong> Our Squires and Knights are the front line of defence from griefers and disruptive people.</li>
    <li><strong>Assist users with server information:</strong> Help users understand how Shy Stage and other channels work so they can become active community members. Avoid moving users into full voice channels when a larger available channel would work better.</li>
    <li><strong>Use de-escalation first:</strong> Before applying a punishment, attempt to de-escalate when the situation allows it.</li>
    <li><strong>With great power comes great responsibility:</strong> The permissions and privileges given to staff must be used correctly. Privilege abuse is not tolerated.</li>
    <li><strong>Stay active:</strong> Staff are expected to complete 14 hours of voice activity per week, which can be split into approximately 2 hours per day. Real life takes priority; use the Staff Breaks channel when you need time away.</li>
    <li><strong>Respect goes both ways:</strong> Higher-ups are there to guide staff in the right direction, and staff should treat one another respectfully.</li>
    <li><strong>You were here first:</strong> If you are first on the scene, lead the conclusion and let staff of the same rank know if you need help. Higher-ups may override this when necessary.</li>
    <li><strong>Confidentiality:</strong> Staff Lounge information must stay away from the public. Do not share private staff information with the community.</li>
    <li><strong>Progression:</strong> Promotions consider performance, activity, and contribution. Demotions can happen when staff rules are broken, requirements are not met, or a staff member receives three strikes or citations.</li>
    <li><strong>Strikes:</strong> Staff members who break these guidelines may receive strikes. Higher-ups decide whether the result is demotion or removal based on the circumstances.</li>
</ul>
<h2>Actions and Accountability</h2>
<p>All staff members are accountable for their actions. Before making a decision, ask yourself:</p>
<ul>
    <li>Have I obtained all the information?</li>
    <li>Am I invested in the dispute?</li>
    <li>Am I aware that a mistake has happened, but no Higher Ups are available to fix it?</li>
</ul>
<p>There may be situations that require more specific judgment. When in doubt, ask a Higher Up. You and only you are accountable for your actions.</p>
<h2>Moderation and Mute Guidance</h2>
<p>Use the following as consistent starting points, not as an inflexible replacement for judgment. Consider intent, context, previous warnings, the user's history, and the safety of everyone involved. Document the reason for every action.</p>
<table>
    <thead><tr><th>Situation</th><th>Starting point</th><th>Follow-up</th></tr></thead>
    <tbody>
        <tr><td>Minor spam or disruptive off-topic behaviour</td><td>5-minute mute</td><td>Explain the issue and de-escalate when possible.</td></tr>
        <tr><td>Repeated minor disruption after a warning</td><td>30-minute mute</td><td>Record the warning and notify a supervisor if it continues.</td></tr>
        <tr><td>Targeted harassment or sustained disruption</td><td>1-hour mute</td><td>Notify management and preserve relevant context.</td></tr>
        <tr><td>Threats, hate, slurs, sexual misconduct, or serious safety concerns</td><td>Escalate immediately</td><td>Do not rely on a mute alone; contact a Higher Up and follow safeguarding procedures.</td></tr>
        <tr><td>Repeated or severe conduct</td><td>Move up the scale</td><td>Ask a Higher Up when the appropriate action is unclear.</td></tr>
    </tbody>
</table>
<h3>Mute command</h3>
<p>If no duration is provided, the default duration is 10 minutes. The maximum mute duration is 3 hours. The Carl Bot applies the NIGHTMARE role, which prevents the user from seeing or typing in text and voice channels. The role is removed automatically when the duration expires. The Tickets channel remains available for an appeal or warning.</p>
<p>Duration shorthand: <code>m</code> = minute, <code>h</code> = hour, <code>d</code> = day.</p>
<ul>
    <li><code>-mute &lt;user&gt; {duration} &lt;reason&gt;</code></li>
    <li><code>-mute @mr.smoothie 1h Mic Spamming within Pillow Talk I.</code></li>
    <li><code>-mute 370982518088007690 30m Mic Spamming within Pillow Talk I.</code></li>
</ul>
<h2>Commands</h2>
<p>All staff are expected to know their commands or know where to find them quickly. Turn on Developer Mode in Discord so you can copy a user's unique ID. This helps ensure commands are run on the correct account.</p>
<h3>Warn</h3>
<p>Warn users when their behaviour is outside acceptable conditions. Three warnings escalate a user to Administration for review. When a fourth warning appears, bring it to a Higher Up immediately.</p>
<ul>
    <li><code>-warn &lt;user&gt; &lt;reason&gt;</code></li>
    <li><code>-warn @mr.smoothie Breaking the following rules: 4, 3, and 11. Please be more respectful of other users.</code></li>
    <li><code>-warn 370982518088007690 Breaking the following rule: 12. Please be more careful with song choices.</code></li>
</ul>
<h3>Stats</h3>
<p><code>s?u</code> allows you to view server statistics for yourself and others.</p>
<p><strong>Keep all commands in bot channels, then purge command messages from public view.</strong></p>
<h2>Logs, Mod Logs, and Promotion/Demotion Logs</h2>
<ul>
    <li><strong>Logs:</strong> Records changes within the server.</li>
    <li><strong>Mod Logs:</strong> Records moderation actions, including who was involved, who ran the command, the reason, and when it happened.</li>
    <li><strong>Promotion and Demotion Logs:</strong> Records staff hires, removals, promotions, and demotions.</li>
</ul>
<h2>Support Tickets</h2>
<p>Support tickets allow community members and staff to raise concerns, make suggestions, or report staff or community members. Tickets are private to the public and can be seen by the staff team.</p>
<ul>
    <li><code>/ticket close</code></li>
    <li><code>/ticket add {user}</code></li>
</ul>
<ul>
    <li>The first staff member who responds is responsible for the ticket. Other staff should remain silent unless asked to join.</li>
    <li>If the ticket reports a specific staff member, that person should not respond to the ticket.</li>
    <li>Knights can assist with an appeal but must contact a Guard or Higher Up for a decision.</li>
    <li>If you become flustered or upset, step away and tag another staff member to take over.</li>
</ul>
<p>Once closed, tickets are saved as text files in a separate channel with their attachments.</p>
<h2>Additional Resources</h2>
<p>Contact a Dreamland Guard or Drowsy Defender whenever you have questions about procedure or a specific situation. Asking for clarity is encouraged. If you need time away, use the staff break process and you can be reinstated with your tags when you return.</p>
<p>Realm Gods are available through an open-door policy for concerns, including concerns about leadership. Concerns may also be submitted anonymously and confidentially.</p>
`;

async function writeAudit(req, action, detail) {
    if (!db || !req.session.currentuser) return;
    try {
        const actorUser = await db.collection('users').findOne(
            { 'login.discordId': req.session.currentuser },
            { projection: { displayName: 1, discordUser: 1 } }
        );
        await db.collection('auditLog').insertOne({
            action,
            detail,
            actor: req.session.currentuser,
            actorDisplayName: actorUser?.displayName || actorUser?.discordUser || req.session.currentuser,
            createdAt: new Date().toISOString().slice(0, 19)
        });
    } catch (error) {
        console.error('Audit logging failed:', error.message);
    }
}

function getEffectiveHousePointAmount(currentPoints, requestedAmount) {
    const amount = Number(requestedAmount);
    return amount > 0 && Number(currentPoints) >= HOUSE_POINT_DOUBLING_THRESHOLD
        ? amount * 2
        : amount;
}

async function awardAutomaticVoicePoints(session) {
    const targetUser = await db.collection('users').findOne(
        { 'login.discordId': session.userId },
        { projection: { displayName: 1, discordUser: 1, house: 1, housePoints: 1, voicePointMinutes: 1 } }
    );
    if (!targetUser) {
        throw new Error(`Voice activity user ${session.userId} was not found.`);
    }

    const sessionMinutes = Math.floor(Number(session.durationSeconds || 0) / 60);
    const creditedMinutes = (Number(targetUser.voicePointMinutes) || 0) + sessionMinutes;
    const completedHours = Math.floor(creditedMinutes / 60);
    const remainingMinutes = creditedMinutes % 60;
    const baseAmount = completedHours * HOUSE_POINT_VOICE_RATE;
    const currentPoints = Number(targetUser.housePoints) || 0;
    const effectiveAmount = getEffectiveHousePointAmount(currentPoints, baseAmount);
    const newPoints = Math.max(0, currentPoints + effectiveAmount);
    const recipientName = targetUser.displayName || targetUser.discordUser || session.userId;
    const reason = `Voice activity: ${completedHours} completed hour${completedHours === 1 ? '' : 's'}`;

    await db.collection('users').updateOne(
        { 'login.discordId': session.userId },
        { $set: { housePoints: newPoints, voicePointMinutes: remainingMinutes } }
    );
    if (baseAmount <= 0) return false;

    await db.collection('housePointsLog').insertOne({
        recipientId: session.userId,
        recipientName,
        recipientHouse: targetUser.house || null,
        amount: effectiveAmount,
        baseAmount,
        reason,
        actorId: 'drowsybot',
        actorName: 'DrowsyBot',
        source: 'voice-activity',
        sourceSessionId: session.sessionId,
        createdAt: new Date().toISOString()
    });
    await db.collection('auditLog').insertOne({
        action: 'Automatically awarded House Points',
        detail: `+${effectiveAmount} pts to ${recipientName} (${reason})`,
        actor: 'drowsybot',
        actorDisplayName: 'DrowsyBot',
        createdAt: new Date().toISOString().slice(0, 19)
    });

    sendDiscordWebhook({
        title: '# 🏆 House Points Awarded Automatically! 🏆',
        color: 0xFBBF24,
        fields: [
            { name: 'Staff Member', value: `${recipientName} (<@${session.userId}>)`, inline: true },
            { name: 'House', value: targetUser.house || 'None', inline: true },
            { name: 'Change', value: `+${effectiveAmount} Pts (Total: ${newPoints})`, inline: true },
            { name: 'Reason', value: reason },
            { name: 'Awarded By', value: 'DrowsyBot · tracked voice activity' }
        ]
    }, 'housePoints');

    createNotification(
        session.userId,
        'House points awarded',
        `+${effectiveAmount} house points were automatically recorded for your tracked voice activity.`,
        '/house-points'
    ).catch((error) => console.error('Failed to create automatic house-points notification:', error.message));

    return true;
}

// AUTHENTICATED USERS MAY READ CHECK-INS; GODS, DEVELOPERS, AND ALLOWED STAFF MAY WRITE THEM.
app.get('/check-ins', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    try {
        console.log('Check-ins request started:', req.query.user || '(default)', req.session.currentuser);
        const settings = await getSettings();
        const requestedDiscordId = typeof req.query.user === 'string' ? req.query.user.trim() : '';
        const searchQuery = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
        const followUpFilter = ['open', 'complete'].includes(req.query.followUp) ? req.query.followUp : '';
        if (hasGodAccess(req) && !requestedDiscordId) {
            const firstUser = await db.collection('users').findOne({}, { projection: { 'login.discordId': 1 }, sort: { displayName: 1 } });
            if (!firstUser?.login?.discordId) return res.status(404).send('No users are available for check-ins.');
            return res.redirect(`/check-ins?user=${encodeURIComponent(firstUser.login.discordId)}`);
        }
        const targetDiscordId = requestedDiscordId || req.session.currentuser;

        if (!targetDiscordId) return res.status(404).send('No user was selected for check-ins.');

        const [users, targetUser, storedCheckIns] = await Promise.all([
            req.session.loggedin
                ? db.collection('users').find({}, { projection: { displayName: 1, discordUser: 1, accountType: 1, 'login.discordId': 1 } }).sort({ displayName: 1 }).toArray()
                : [],
            db.collection('users').findOne(
                { 'login.discordId': targetDiscordId },
                { projection: { displayName: 1, discordUser: 1, accountType: 1, 'login.discordId': 1 } }
            ),
            db.collection('checkIns').find({ targetDiscordId }).sort({ createdAt: -1 }).toArray()
        ]);

        if (!targetUser) return res.status(404).send('The selected user could not be found.');
        const checkIns = storedCheckIns
            .filter((checkIn) => canViewCheckIn(req, checkIn))
            .filter((checkIn) => !searchQuery || [checkIn.note, checkIn.authorDisplayName, checkIn.followUpText].some((value) => String(value || '').toLowerCase().includes(searchQuery)))
            .filter((checkIn) => !followUpFilter || (followUpFilter === 'complete' ? checkIn.followUpComplete : checkIn.followUpText && !checkIn.followUpComplete));

        res.render('pages/check-ins', {
            page: 'check-ins',
            users,
            targetUser,
            checkIns,
            canCreate: hasCheckInAccess(req, settings),
            canSelectUser: true,
            searchQuery,
            followUpFilter,
            checkInTemplates: [
                { name: 'General check-in', note: '' },
                { name: 'Welfare check', note: 'Reason for check-in:\n\nHow the member is doing:\n\nSupport or follow-up needed:\n' },
                { name: 'Performance check-in', note: 'What is going well:\n\nAreas to improve:\n\nAgreed actions:\n' },
                { name: 'Return from LOA', note: 'Return date:\n\nHow the member is settling back in:\n\nSupport or follow-up needed:\n' }
            ]
        });
    } catch (error) {
        console.error('Error loading check-ins:', error.stack || error);
        res.status(500).send('Unable to load check-ins. Check the application log for the request error.');
    }
});

app.post('/check-ins', requireDatabase, (req, res) => checkInUpload.single('attachment')(req, res, async (uploadError) => {
    if (!req.session.loggedin) return res.redirect('/');
    const settings = await getSettings();
    if (!hasCheckInAccess(req, settings)) return res.status(403).send('You do not have permission to create check-ins.');

    if (uploadError) {
        req.flash('error_msg', uploadError.message || 'Unable to upload the attachment.');
        return res.redirect(`/check-ins?user=${encodeURIComponent(req.body?.targetDiscordId || '')}`);
    }

    const targetDiscordId = typeof req.body.targetDiscordId === 'string' ? req.body.targetDiscordId.trim() : '';
    const note = typeof req.body.note === 'string' ? req.body.note.trim() : '';
    const visibility = ['all', 'staff', 'gods'].includes(req.body.visibility) ? req.body.visibility : 'all';
    const visibleUserIds = Array.isArray(req.body.visibleUserIds) ? req.body.visibleUserIds : (req.body.visibleUserIds ? [req.body.visibleUserIds] : []);
    const followUpText = typeof req.body.followUpText === 'string' ? req.body.followUpText.trim().slice(0, 1000) : '';
    const followUpDueDate = /^\d{4}-\d{2}-\d{2}$/.test(req.body.followUpDueDate || '') ? req.body.followUpDueDate : '';
    if (!targetDiscordId || !note || note.length > 5000 || (visibility === 'staff' && !visibleUserIds.length)) {
        req.flash('error_msg', 'Choose a user and enter a note of no more than 5,000 characters.');
        return res.redirect(`/check-ins${targetDiscordId ? `?user=${encodeURIComponent(targetDiscordId)}` : ''}`);
    }

    try {
        const [targetUser, author] = await Promise.all([
            db.collection('users').findOne({ 'login.discordId': targetDiscordId }, { projection: { displayName: 1, discordUser: 1, 'login.discordId': 1 } }),
            db.collection('users').findOne({ 'login.discordId': req.session.currentuser }, { projection: { displayName: 1, discordUser: 1 } })
        ]);
        if (!targetUser) return res.status(404).send('The selected user could not be found.');

        const newAttachment = await persistCheckInAttachment(req.file);

        await db.collection('checkIns').insertOne({
            targetDiscordId,
            targetDisplayName: targetUser.displayName || targetUser.discordUser || targetDiscordId,
            note,
            visibility,
            visibleUserIds: [...new Set(visibleUserIds.map((id) => String(id).trim()).filter(Boolean))],
            followUpText,
            followUpDueDate,
            followUpComplete: false,
            attachments: newAttachment ? [newAttachment] : [],
            editHistory: [],
            authorDiscordId: req.session.currentuser,
            authorDisplayName: author?.displayName || author?.discordUser || req.session.currentuser,
            createdAt: new Date().toISOString()
        });
        await writeAudit(req, 'Added private check-in note', `${targetUser.displayName || targetDiscordId}`);
        req.flash('success_msg', 'Check-in note added to the user record.');
        res.redirect(`/check-ins?user=${encodeURIComponent(targetDiscordId)}#notes`);
    } catch (error) {
        console.error('Error saving check-in:', error);
        req.flash('error_msg', 'Unable to save the check-in note.');
        res.redirect(`/check-ins?user=${encodeURIComponent(targetDiscordId)}`);
    }
}));

app.post('/check-ins/:checkInId/edit', requireDatabase, (req, res) => checkInUpload.single('attachment')(req, res, async (uploadError) => {
    if (!req.session.loggedin) return res.redirect('/');

    const settings = await getSettings();
    if (!hasCheckInAccess(req, settings)) return res.status(403).send('You do not have permission to edit check-ins.');
    if (!ObjectId.isValid(req.params.checkInId)) return res.status(400).send('Invalid check-in note.');
    if (uploadError) {
        req.flash('error_msg', uploadError.message || 'Unable to upload the attachment.');
        return res.redirect(`/check-ins?user=${encodeURIComponent(req.body?.targetDiscordId || '')}`);
    }

    const note = typeof req.body.note === 'string' ? req.body.note.trim() : '';
    if (!note || note.length > 5000) {
        req.flash('error_msg', 'Enter a note of no more than 5,000 characters.');
        return res.redirect(`/check-ins?user=${encodeURIComponent(req.body.targetDiscordId || '')}`);
    }

    try {
        const previousNote = await db.collection('checkIns').findOne({ _id: new ObjectId(req.params.checkInId) });
        if (!previousNote) return res.status(404).send('Check-in note not found.');
        const newAttachment = await persistCheckInAttachment(req.file);
        await db.collection('checkIns').updateOne(
            { _id: previousNote._id },
            {
                $set: { note, updatedAt: new Date().toISOString(), updatedBy: req.session.currentuser },
                $push: {
                    editHistory: { note: previousNote.note, editedAt: new Date().toISOString(), editedBy: req.session.currentuser },
                    ...(newAttachment ? { attachments: newAttachment } : {})
                }
            }
        );

        await writeAudit(req, 'Edited private check-in note', previousNote.targetDisplayName || previousNote.targetDiscordId);
        req.flash('success_msg', 'Check-in note updated.');
        res.redirect(`/check-ins?user=${encodeURIComponent(previousNote.targetDiscordId)}`);
    } catch (error) {
        console.error('Error editing check-in:', error);
        req.flash('error_msg', 'Unable to edit the check-in note.');
        res.redirect(`/check-ins?user=${encodeURIComponent(req.body.targetDiscordId || '')}`);
    }
}));

app.post('/check-ins/:checkInId/delete', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    const settings = await getSettings();
    if (!hasCheckInAccess(req, settings)) return res.status(403).send('You do not have permission to delete check-ins.');
    if (!ObjectId.isValid(req.params.checkInId)) return res.status(400).send('Invalid check-in note.');

    try {
        const result = await db.collection('checkIns').findOneAndDelete({ _id: new ObjectId(req.params.checkInId) });
        const deletedNote = result?.value || result;
        if (!deletedNote) return res.status(404).send('Check-in note not found.');

        await writeAudit(req, 'Deleted private check-in note', deletedNote.targetDisplayName || deletedNote.targetDiscordId);
        req.flash('success_msg', 'Check-in note deleted.');
        res.redirect(`/check-ins?user=${encodeURIComponent(deletedNote.targetDiscordId)}`);
    } catch (error) {
        console.error('Error deleting check-in:', error);
        req.flash('error_msg', 'Unable to delete the check-in note.');
        res.redirect(`/check-ins?user=${encodeURIComponent(req.body.targetDiscordId || '')}`);
    }
});

app.post('/check-ins/:checkInId/follow-up', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');
    const settings = await getSettings();
    if (!hasCheckInAccess(req, settings)) return res.status(403).send('You do not have permission to update follow-ups.');
    if (!ObjectId.isValid(req.params.checkInId)) return res.status(400).send('Invalid check-in note.');

    try {
        const checkIn = await db.collection('checkIns').findOne({ _id: new ObjectId(req.params.checkInId) });
        if (!checkIn) return res.status(404).send('Check-in note not found.');
        await db.collection('checkIns').updateOne(
            { _id: checkIn._id },
            { $set: { followUpComplete: req.body.completed === 'true', updatedAt: new Date().toISOString(), updatedBy: req.session.currentuser } }
        );
        res.redirect(`/check-ins?user=${encodeURIComponent(checkIn.targetDiscordId)}`);
    } catch (error) {
        console.error('Error updating check-in follow-up:', error);
        res.status(500).send('Unable to update follow-up.');
    }
});

app.get('/check-ins/:checkInId/attachment/:filename', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');
    if (!ObjectId.isValid(req.params.checkInId)) return res.status(400).send('Invalid check-in note.');

    try {
        const checkIn = await db.collection('checkIns').findOne({ _id: new ObjectId(req.params.checkInId) });
        const attachment = checkIn?.attachments?.find((item) => item.filename === req.params.filename);
        if (!checkIn || !attachment || !canViewCheckIn(req, checkIn)) return res.status(404).send('Attachment not found.');
        const storedAttachment = await db.collection('checkInAttachments').findOne(
            { _id: attachment.filename },
            { projection: { contentType: 1, data: 1 } }
        );
        if (storedAttachment?.data) {
            return res.type(storedAttachment.contentType || attachment.mimeType || 'application/octet-stream')
                .send(storedAttachment.data.buffer || storedAttachment.data);
        }
        return res.sendFile(path.join(CHECK_IN_UPLOAD_DIR, path.basename(attachment.filename)));
    } catch (error) {
        console.error('Error loading check-in attachment:', error);
        return res.status(500).send('Unable to load attachment.');
    }
});

// POST PAYLOAD TO A SPECIFIC DISCORD WEBHOOK URL
function postWebhookPayload(webhookUrl, embed, messageOnly = false) {
    if (!webhookUrl || !webhookUrl.startsWith('https://discord.com/api/webhooks/')) return;

    try {
        const message = [
            embed.title,
            ...(embed.fields || []).map((field) => `**${field.name}:** ${field.value}`),
            embed.description
        ].filter(Boolean).join('\n');
        const payload = JSON.stringify({
            username: 'Drowsy Vocals Management',
            avatar_url: 'https://manage.drowsyvocals.com/assets/sloth.jpg',
            ...(messageOnly
                ? { content: message }
                : {
                    embeds: [
                        {
                            color: embed.color || 0xB7B2A7,
                            timestamp: new Date().toISOString(),
                            footer: { text: 'Drowsy Vocals Staff Portal' },
                            ...embed
                        }
                    ]
                })
        });

        const parsedUrl = new URL(webhookUrl);
        const reqOptions = {
            hostname: parsedUrl.hostname,
            port: parsedUrl.port || 443,
            path: `${parsedUrl.pathname}${parsedUrl.search}`,
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Content-Length': Buffer.byteLength(payload)
            }
        };

        const postReq = https.request(reqOptions, (res) => {
            if (res.statusCode >= 400) {
                console.error(`Discord webhook returned status ${res.statusCode}`);
            }
        });

        postReq.on('error', (err) => {
            console.error('Discord webhook request failed:', err.message);
        });

        postReq.write(payload);
        postReq.end();
    } catch (err) {
        console.error('Error posting to Discord webhook:', err.message);
    }
}

// SEND NOTIFICATION TO CONFIGURED DISCORD WEBHOOK (ROUTES TO SPECIFIC CHANNEL WEBHOOK IF CONFIGURED)
async function sendDiscordWebhook(embed, eventType = null) {
    if (!isDatabaseReady || !db) return;
    try {
        const settings = await getSettings();
        const webhookConfig = settings.webhooks || {};

        let targetUrl = (webhookConfig.url || '').trim();

        if (eventType === 'housePoints') {
            if (webhookConfig.notifyHousePoints === false) return;
            if (webhookConfig.housePointsUrl && webhookConfig.housePointsUrl.trim().startsWith('https://discord.com/api/webhooks/')) {
                targetUrl = webhookConfig.housePointsUrl.trim();
            }
        } else if (eventType === 'events') {
            if (webhookConfig.notifyEvents === false) return;
            if (webhookConfig.eventsUrl && webhookConfig.eventsUrl.trim().startsWith('https://discord.com/api/webhooks/')) {
                targetUrl = webhookConfig.eventsUrl.trim();
            }
        } else if (eventType === 'loa' && webhookConfig.notifyLoa === false) {
            return;
        } else if ((eventType === 'strikes' || eventType === 'appeals') && webhookConfig.notifyStrikes === false) {
            return;
        } else if (eventType === 'feedback' && webhookConfig.notifyFeedback === false) {
            return;
        } else if (eventType === 'applications' && webhookConfig.notifyApplications === false) {
            return;
        } else if (eventType === 'pdLogs') {
            if (webhookConfig.notifyPdLogs === false) return;
            targetUrl = '';
            if (webhookConfig.pdLogsUrl && webhookConfig.pdLogsUrl.trim().startsWith('https://discord.com/api/webhooks/')) {
                targetUrl = webhookConfig.pdLogsUrl.trim();
            }
        }

        if (!targetUrl || !targetUrl.startsWith('https://discord.com/api/webhooks/')) {
            return;
        }

        postWebhookPayload(targetUrl, embed, eventType === 'housePoints' || eventType === 'pdLogs');
    } catch (error) {
        console.error('Error sending Discord webhook:', error.message);
    }
}

app.use(async (req, res, next) => {
    if (!isDatabaseReady || !db || !req.session.loggedin) return next();
    try {
        const settings = await getSettings();
        res.locals.checkInAccess = hasCheckInAccess(req, settings);
        if (hasManagementAccess(req)) {
            const managementQueries = [
                db.collection('users').countDocuments({ 'loaRequests.status': 'Pending' }),
                db.collection('applications').countDocuments({ status: 'Pending' })
            ];
            if (hasFeedbackManagementAccess(req)) {
                managementQueries.splice(1, 0, db.collection('feedback').countDocuments({ status: { $in: ['New', null] } }));
            }
            const results = await Promise.all(managementQueries);
            const pendingLoa = results[0];
            const newFeedback = hasFeedbackManagementAccess(req) ? results[1] : 0;
            const pendingApps = hasFeedbackManagementAccess(req) ? results[2] : results[1];
            if (pendingLoa) res.locals.notifications.push({ href: '/loa', text: `${pendingLoa} pending LOA request${pendingLoa === 1 ? '' : 's'}` });
            if (hasFeedbackManagementAccess(req) && newFeedback) res.locals.notifications.push({ href: '/feedback', text: `${newFeedback} feedback item${newFeedback === 1 ? '' : 's'} to review` });
            if (pendingApps) res.locals.notifications.push({ href: '/applications', text: `${pendingApps} pending application${pendingApps === 1 ? '' : 's'}` });
        }

        const storedNotifications = await db.collection('notifications')
            .find({ recipientId: req.session.currentuser, readAt: null })
            .sort({ createdAt: -1 })
            .limit(5)
            .toArray();
        storedNotifications.forEach((notification) => {
            res.locals.notifications.push({
                href: '/notifications',
                text: notification.title,
                notificationId: notification._id.toString()
            });
        });
    } catch (error) {
        console.error('Notification refresh failed:', error.message);
    }
    next();
});

// DEFAULT TARGETS DISPLAYED ON THE STAFF BINGO BOARD.
const DEFAULT_BINGO_GOALS = [
    { id: '1', label: '1', target: '3 HP', challenge: 'Earn at least 3 House Points this week.', group: 'hp' },
    { id: '2', label: '2', target: '2 HP', challenge: 'Complete another activity worth 2 House Points.', group: 'hp' },
    { id: '3', label: '3', target: '2 HP', challenge: 'Support your house through a second 2 HP contribution.', group: 'hp' },
    { id: '4', label: '4', target: '2 HP', challenge: 'Contribute 2 House Points from a different task.', group: 'hp' },
    { id: '5', label: '5', target: '3 HP', challenge: 'Finish the week with one more 3 HP contribution.', group: 'hp' },
    { id: '6', label: '6', target: '2500 CC', challenge: 'Earn or collect 2,500 Casino Coins.', group: 'cc' },
    { id: '7', label: '7', target: '2500 CC', challenge: 'Reach another 2,500 Casino Coins target.', group: 'cc' },
    { id: '8', label: '8', target: '6000 CC', challenge: 'Complete the high-value 6,000 Casino Coins milestone.', group: 'cc' },
    { id: '9', label: '9', target: '1000 CC', challenge: 'Gain 1,000 Casino Coins from normal activity.', group: 'cc' },
    { id: '10', label: '10', target: '1000 CC', challenge: 'Close out with a final 1,000 Casino Coins milestone.', group: 'cc' }
];

const DEFAULT_BINGO_TEMPLATE = Object.freeze({
    id: 'default-weekly',
    name: 'Default Weekly Board',
    goals: DEFAULT_BINGO_GOALS,
    centerSlot: { text: 'FREE', imageUrl: null }
});

const HALLOWEEN_BINGO_GOALS = [
    { id: '1', label: '1', target: 'Reply to 3 Messages', challenge: 'Reply to at least 3 messages in #general this week.', group: 'misc' },
    { id: '2', label: '2', target: 'Help a Member', challenge: 'Help a member with a question in chat.', group: 'misc' },
    { id: '3', label: '3', target: 'Make a New Friend', challenge: 'Start a friendly conversation with someone new.', group: 'misc' },
    { id: '4', label: '4', target: 'Movie/Listen Party', challenge: 'Join a movie night or listen party event.', group: 'misc' },
    { id: '5', label: '5', target: '50 VC Hours', challenge: 'Reach 50 hours in voice channels.', group: 'misc' },
    { id: '6', label: '6', target: 'Start a New Convo', challenge: 'Start a conversation with someone you do not usually talk to.', group: 'misc' },
    { id: '7', label: '7', target: 'Host a Pop-Up VC', challenge: 'Host a pop-up VC activity for the community.', group: 'misc' },
    { id: '8', label: '8', target: 'Bump Server Twice', challenge: 'Bump the server 2 times.', group: 'misc' },
    { id: '9', label: '9', target: 'Host in Shy Stage', challenge: 'Host an event in a shy stage.', group: 'misc' },
    { id: '10', label: '10', target: 'Vote 3 Times', challenge: 'Vote for the server 3 times.', group: 'misc' },
    { id: '11', label: '11', target: 'Share Music Tutorial', challenge: 'Post a music tutorial for others to learn from.', group: 'misc' },
    { id: '12', label: '12', target: 'Share a Spotify Song', challenge: 'Share a Spotify track recommendation.', group: 'misc' },
    { id: '13', label: '13', target: 'Answer a Ticket', challenge: 'Respond to and help resolve a community ticket.', group: 'misc' },
    { id: '14', label: '14', target: 'React to Event Alerts', challenge: 'React to event alerts to boost visibility.', group: 'misc' },
    { id: '15', label: '15', target: '🥧 Pumpkin Pie Moment', challenge: 'Share a seasonal pie/pumpkin vibe moment in chat.', group: 'misc' },
    { id: '16', label: '16', target: 'Teach the Casino', challenge: 'Teach someone how to use the casino features.', group: 'misc' },
    { id: '17', label: '17', target: 'Welcome 5 Members', challenge: 'Welcome at least 5 members this week.', group: 'misc' },
    { id: '18', label: '18', target: 'Promote Staff Apps', challenge: 'Promote staff applications in the server.', group: 'misc' },
    { id: '19', label: '19', target: 'Create Art', challenge: 'Create and share a piece of art.', group: 'misc' },
    { id: '20', label: '20', target: 'Refer a Member to Staff', challenge: 'Refer a member who could be a good staff fit.', group: 'misc' },
    { id: '21', label: '21', target: 'Listen in on Interview', challenge: 'Sit in on an interview session.', group: 'misc' },
    { id: '22', label: '22', target: 'Carve a Pumpkin', challenge: 'Share your carved pumpkin (or pumpkin design).', group: 'misc' },
    { id: '23', label: '23', target: 'Post Spooky Selfie', challenge: 'Post a spooky selfie in the community.', group: 'misc' },
    { id: '24', label: '24', target: '👻 Ghost Sighting', challenge: 'Drop a ghost-themed post or reaction in chat.', group: 'misc' }
];

const HALLOWEEN_BINGO_TEMPLATE = Object.freeze({
    id: 'halloween-edition',
    name: 'Halloween Edition',
    goals: HALLOWEEN_BINGO_GOALS
});

function inferBingoGoalGroup(target = '') {
    const normalized = target.toString().toLowerCase();
    if (normalized.includes('hp') || normalized.includes('house point')) return 'hp';
    if (normalized.includes('cc') || normalized.includes('coin')) return 'cc';
    return 'misc';
}

function normalizeBingoGoal(goal, index) {
    const target = (goal?.target ?? '').toString().trim();
    if (!target) return null;
    const challenge = (goal?.challenge ?? target).toString().trim() || target;
    const targetRewardMatch = target.match(/-?\d[\d,]*/);
    const parsedTargetReward = targetRewardMatch
        ? Number.parseInt(targetRewardMatch[0].replace(/,/g, ''), 10)
        : 0;
    const storedReward = Number(goal?.rewardValue);
    const imageUrl = typeof goal?.imageUrl === 'string' && /^\/uploads\/bingo\/[A-Za-z0-9._-]+$/.test(goal.imageUrl)
        ? goal.imageUrl
        : null;
    const safeIndex = index + 1;
    return {
        id: (goal?.id ?? String(safeIndex)).toString(),
        label: (goal?.label ?? String(safeIndex)).toString(),
        target,
        challenge,
        group: ['hp', 'cc', 'misc'].includes(goal?.group) ? goal.group : inferBingoGoalGroup(target),
        rewardValue: Number.isFinite(storedReward) ? storedReward : parsedTargetReward,
        imageUrl
    };
}

function getBingoGoalRewardValue(goal = {}) {
    if (!goal || !['hp', 'cc'].includes(goal.group)) return 0;
    if (Number.isFinite(Number(goal.rewardValue))) return Number(goal.rewardValue);
    const targetText = (goal.target ?? '').toString();
    const numberMatch = targetText.match(/-?\d[\d,]*/);
    if (!numberMatch) return 0;
    const parsed = Number.parseInt(numberMatch[0].replace(/,/g, ''), 10);
    return Number.isFinite(parsed) ? parsed : 0;
}

function normalizeBingoTemplate(template, index) {
    const rawGoals = Array.isArray(template?.goals) ? template.goals : [];
    const goals = rawGoals
        .map((goal, goalIndex) => normalizeBingoGoal(goal, goalIndex))
        .filter(Boolean);
    if (!goals.length) return null;
    const centerSlot = template?.centerSlot || {};
    const centerImageUrl = typeof centerSlot.imageUrl === 'string'
        && /^\/uploads\/bingo\/[A-Za-z0-9._-]+$/.test(centerSlot.imageUrl)
        ? centerSlot.imageUrl
        : null;
    const fillerSlots = (Array.isArray(template?.fillerSlots) ? template.fillerSlots : [])
        .map((slot) => {
            const position = Number(slot?.position);
            const imageUrl = typeof slot?.imageUrl === 'string'
                && /^\/uploads\/bingo\/[A-Za-z0-9._-]+$/.test(slot.imageUrl)
                ? slot.imageUrl
                : null;
            return Number.isInteger(position) && position >= 0 && position < 25 && position !== 12 && imageUrl
                ? { position, imageUrl }
                : null;
        })
        .filter(Boolean);
    return {
        id: (template?.id ?? `template-${index + 1}`).toString(),
        name: (template?.name ?? `Bingo Template ${index + 1}`).toString().trim() || `Bingo Template ${index + 1}`,
        goals,
        centerSlot: {
            text: (centerSlot.text ?? 'FREE').toString().trim().slice(0, 80) || 'FREE',
            imageUrl: centerImageUrl
        },
        fillerSlots
    };
}

function getBingoTemplateConfig(settings = {}) {
    const builtInTemplates = [DEFAULT_BINGO_TEMPLATE, HALLOWEEN_BINGO_TEMPLATE];
    const rawTemplates = Array.isArray(settings.bingoTemplates) && settings.bingoTemplates.length
        ? settings.bingoTemplates
        : builtInTemplates;
    const normalizedUserTemplates = rawTemplates
        .map((template, index) => normalizeBingoTemplate(template, index))
        .filter(Boolean);
    const existingTemplateIds = new Set(normalizedUserTemplates.map((template) => template.id));
    const normalizedBuiltIns = builtInTemplates
        .map((template, index) => normalizeBingoTemplate(template, index))
        .filter((template) => template && !existingTemplateIds.has(template.id));
    const templates = [...normalizedUserTemplates, ...normalizedBuiltIns];

    if (!templates.length) {
        templates.push(normalizeBingoTemplate(DEFAULT_BINGO_TEMPLATE, 0));
    }

    let activeTemplateId = (settings.activeBingoTemplateId ?? '').toString();
    if (!templates.some((template) => template.id === activeTemplateId)) {
        activeTemplateId = templates[0].id;
    }

    const activeTemplate = templates.find((template) => template.id === activeTemplateId) || templates[0];
    return {
        templates,
        activeTemplateId: activeTemplate.id,
        activeTemplate,
        bingoGoals: activeTemplate.goals
    };
}

function resolveBingoReturnPath(rawReturnTo, fallback = '/bingo') {
    const returnTo = (rawReturnTo ?? '').toString().trim();
    if (/^\/bingo(?:\?previewTemplateId=[A-Za-z0-9_-]+)?(?:#[-\w]+)?$/i.test(returnTo)) return returnTo;
    if (/^\/bot(?:#[-\w]+)?$/i.test(returnTo)) return returnTo;
    return fallback;
}

function parseBingoGoalsFromTemplateRequest(body = {}) {
    const goalTargetsInput = Array.isArray(body.goalTargets)
        ? body.goalTargets
        : (body.goalTargets ? [body.goalTargets] : []);
    const goalChallengesInput = Array.isArray(body.goalChallenges)
        ? body.goalChallenges
        : (body.goalChallenges ? [body.goalChallenges] : []);
    const goalsFromInputs = goalTargetsInput
        .map((targetValue, index) => {
            const target = (targetValue ?? '').toString().trim().replace(/^(\d+[.)-]\s*|[-*•]\s*)/, '').trim();
            const challenge = (goalChallengesInput[index] ?? '').toString().trim();
            if (!target) return null;
            return {
                target,
                challenge: challenge || `Complete: ${target}`
            };
        })
        .filter(Boolean);

    const goalsText = (body.goalsText ?? '').toString();
    const goalsFromText = goalsText
        .split(/[\r\n;,]+/)
        .map((line) => line.trim())
        .filter(Boolean);
    const parsedGoalsFromText = goalsFromText
        .map((line) => {
            const cleanedLine = line.replace(/^(\d+[.)-]\s*|[-*•]\s*)/, '').trim();
            if (!cleanedLine) return null;
            const [rawTarget, ...rawChallengeParts] = cleanedLine.split('|');
            const target = (rawTarget ?? '').trim();
            const challenge = rawChallengeParts.join('|').trim();
            if (!target) return null;
            return {
                target,
                challenge: challenge || `Complete: ${target}`
            };
        })
        .filter(Boolean);

    return goalsFromInputs.length ? goalsFromInputs : parsedGoalsFromText;
}

function getBingoEligibilityOrder(settings = {}) {
    const normalizeRank = (rank) => (rank || '').toString().toLowerCase().replace(/\./g, '').trim();
    const ranks = Array.isArray(settings.ranks) ? settings.ranks : [];
    const drowsyDefenderRank = ranks.find((rank) => normalizeRank(rank.name) === normalizeRank('Drowsy Defender'));
    const dreamyDefenderRank = ranks.find((rank) => normalizeRank(rank.name) === normalizeRank('Dreamy Defender'));
    const guardRank = ranks.find((rank) => normalizeRank(rank.name) === normalizeRank('Dreamland Guard'));
    const baselineRank = drowsyDefenderRank || dreamyDefenderRank || guardRank;
    return baselineRank?.order;
}

function isEligibleForBingo(settings = {}, accountType = '') {
    const baselineOrder = getBingoEligibilityOrder(settings);
    if (!Number.isFinite(baselineOrder)) return false;
    const normalizeRank = (rank) => (rank || '').toString().toLowerCase().replace(/\./g, '').trim();
    const userRank = (settings.ranks || []).find((rank) => normalizeRank(rank.name) === normalizeRank(accountType));
    return Boolean(userRank) && (userRank.order ?? 0) >= baselineOrder;
}

// A USER IS CONSIDERED "ONLINE" IF SEEN WITHIN THIS WINDOW
const ONLINE_THRESHOLD_MS = 2 * 60 * 1000;

const AVATAR_MIME_EXTENSIONS = {
    'image/png': '.png',
    'image/jpeg': '.jpg',
    'image/webp': '.webp'
};

const avatarUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 2 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        if (!AVATAR_MIME_EXTENSIONS[file.mimetype]) {
            return cb(new Error('Only PNG, JPEG, or WEBP images are allowed.'));
        }
        cb(null, true);
    }
});

const profileBackgroundUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 5 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        if (!AVATAR_MIME_EXTENSIONS[file.mimetype]) {
            return cb(new Error('Only PNG, JPEG, or WEBP images are allowed.'));
        }
        cb(null, true);
    }
});

const CHECK_IN_UPLOAD_DIR = path.join(__dirname, 'public', 'uploads', 'check-ins');
fs.mkdirSync(CHECK_IN_UPLOAD_DIR, { recursive: true });

const BINGO_IMAGE_DIR = path.join(__dirname, 'public', 'uploads', 'bingo');
fs.mkdirSync(BINGO_IMAGE_DIR, { recursive: true });

const bingoTemplateUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 5 * 1024 * 1024, files: 30 },
    fileFilter: (req, file, cb) => {
        if (!AVATAR_MIME_EXTENSIONS[file.mimetype]) {
            return cb(new Error('Only PNG, JPEG, or WEBP images are allowed.'));
        }
        cb(null, true);
    }
});

function handleBingoTemplateUpload(req, res, next) {
    bingoTemplateUpload.any()(req, res, (error) => {
        if (error) {
            req.flash('error_msg', error.message || 'Unable to upload Bingo goal images.');
            return res.redirect('/bingo');
        }
        next();
    });
}

function getBingoGoalUpload(req, index) {
    return (req.files || []).find((file) => file.fieldname === `goalImages[${index}]`);
}

function getBingoCenterUpload(req) {
    return (req.files || []).find((file) => file.fieldname === 'centerImage');
}

function getBingoFillerUpload(req, index) {
    return (req.files || []).find((file) => file.fieldname === `fillerImages[${index}]`);
}

function getBingoFillerPositions(value) {
    const values = Array.isArray(value) ? value : (value ? [value] : []);
    return values.map((rawPosition) => {
        const position = Number(rawPosition);
        return Number.isInteger(position) && position >= 0 && position < 25 && position !== 12 ? position : null;
    });
}

function getUploadedBingoFillerPositions(req) {
    return (req.files || [])
        .map((file) => file.fieldname.match(/^fillerImages\[(\d+)\]$/))
        .filter(Boolean)
        .map((match) => Number(match[1]))
        .filter((position) => position >= 0 && position < 25 && position !== 12);
}

async function saveBingoGoalImage(file) {
    const extension = AVATAR_MIME_EXTENSIONS[file.mimetype];
    const filename = `goal-${Date.now()}-${crypto.randomBytes(6).toString('hex')}${extension}`;
    await fs.promises.writeFile(path.join(BINGO_IMAGE_DIR, filename), file.buffer);
    await db.collection('bingoImages').updateOne(
        { _id: filename },
        {
            $set: {
                contentType: file.mimetype,
                data: file.buffer,
                updatedAt: new Date()
            }
        },
        { upsert: true }
    );
    return `/uploads/bingo/${filename}`;
}

async function deleteBingoGoalImage(imageUrl) {
    if (!/^\/uploads\/bingo\/[A-Za-z0-9._-]+$/.test(imageUrl || '')) return;
    try {
        await fs.promises.unlink(path.join(BINGO_IMAGE_DIR, path.basename(imageUrl)));
    } catch (error) {
        if (error.code !== 'ENOENT') console.error('Bingo image cleanup failed:', error.message);
    }
    try {
        await db.collection('bingoImages').deleteOne({ _id: path.basename(imageUrl) });
    } catch (error) {
        console.error('Bingo image database cleanup failed:', error.message);
    }

    function getBingoTemplateImageUrls(template) {
        return [
            template?.centerSlot?.imageUrl,
            ...(template?.goals || []).map((goal) => goal.imageUrl),
            ...(template?.fillerSlots || []).map((slot) => slot.imageUrl)
        ].filter((imageUrl) => typeof imageUrl === 'string');
    }
}

const checkInUpload = multer({
    storage: multer.diskStorage({
        destination: (req, file, cb) => cb(null, CHECK_IN_UPLOAD_DIR),
        filename: (req, file, cb) => cb(null, `check-in-${Date.now()}-${crypto.randomBytes(6).toString('hex')}${path.extname(file.originalname).toLowerCase()}`)
    }),
    limits: { fileSize: 8 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        const allowedMimes = ['image/png', 'image/jpeg', 'image/webp', 'application/pdf', 'text/plain'];
        if (!allowedMimes.includes(file.mimetype)) return cb(new Error('Only PNG, JPEG, WEBP, PDF, or text files are allowed.'));
        cb(null, true);
    }
});

async function persistCheckInAttachment(file) {
    if (!file) return null;
    const attachmentData = await fs.promises.readFile(file.path);
    await db.collection('checkInAttachments').updateOne(
        { _id: file.filename },
        {
            $set: {
                contentType: file.mimetype,
                data: attachmentData,
                updatedAt: new Date()
            }
        },
        { upsert: true }
    );
    return {
        filename: file.filename,
        originalName: file.originalname,
        mimeType: file.mimetype,
        size: file.size
    };
}

// DROWSY DISCORD BOT INTEGRATION PATHS & HELPERS
const DROWSY_BOT_DIR = process.env.DROWSY_BOT_DIR || path.resolve(__dirname, '..', 'drowsybot2');
const BOT_DATA_DIR = path.join(DROWSY_BOT_DIR, 'data');
const BOT_ASSETS_DIR = path.join(DROWSY_BOT_DIR, 'assets');
const BOT_ADS_DIR = path.join(BOT_ASSETS_DIR, 'ads');
const BOT_ENV_FILE = path.join(DROWSY_BOT_DIR, '.env');

try {
    fs.mkdirSync(BOT_DATA_DIR, { recursive: true });
    fs.mkdirSync(BOT_ASSETS_DIR, { recursive: true });
    fs.mkdirSync(BOT_ADS_DIR, { recursive: true });
} catch (e) {
    console.error('Bot directories init error:', e.message);
}

app.use('/bot-assets/ads', express.static(BOT_ADS_DIR));

const botAdUpload = multer({
    storage: multer.diskStorage({
        destination: (req, file, cb) => cb(null, BOT_ADS_DIR),
        filename: (req, file, cb) => {
            const ext = path.extname(file.originalname).toLowerCase() || '.png';
            const safeName = `ad-${Date.now()}-${crypto.randomBytes(4).toString('hex')}${ext}`;
            cb(null, safeName);
        }
    }),
    limits: { fileSize: 10 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        const allowedMimes = ['image/png', 'image/jpeg', 'image/webp', 'image/gif'];
        if (!allowedMimes.includes(file.mimetype)) {
            return cb(new Error('Only PNG, JPEG, WEBP, or GIF images are allowed.'));
        }
        cb(null, true);
    }
});

function readBotJson(filePath, fallback = {}) {
    try {
        if (fs.existsSync(filePath)) {
            return JSON.parse(fs.readFileSync(filePath, 'utf8'));
        }
    } catch (e) {
        console.error(`Failed to read bot JSON at ${filePath}:`, e.message);
    }
    return fallback;
}

function writeBotJson(filePath, data) {
    try {
        const dir = path.dirname(filePath);
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
        return true;
    } catch (e) {
        console.error(`Failed to write bot JSON at ${filePath}:`, e.message);
        return false;
    }
}

function parseBotEnv(filePath) {
    if (!fs.existsSync(filePath)) return {};
    try {
        const content = fs.readFileSync(filePath, 'utf8');
        const env = {};
        for (const line of content.split('\n')) {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#')) continue;
            const idx = trimmed.indexOf('=');
            if (idx > 0) {
                const key = trimmed.slice(0, idx).trim();
                let val = trimmed.slice(idx + 1).trim();
                if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
                    val = val.slice(1, -1);
                }
                env[key] = val;
            }
        }
        return env;
    } catch (e) {
        console.error('Failed to parse bot .env:', e.message);
        return {};
    }
}

function updateBotEnv(filePath, updates) {
    if (!fs.existsSync(filePath)) return false;
    try {
        let content = fs.readFileSync(filePath, 'utf8');
        for (const [key, val] of Object.entries(updates)) {
            const regex = new RegExp(`^${key}=.*$`, 'm');
            if (regex.test(content)) {
                content = content.replace(regex, `${key}=${val}`);
            } else {
                content += `\n${key}=${val}`;
            }
        }
        fs.writeFileSync(filePath, content, 'utf8');
        return true;
    } catch (e) {
        console.error('Failed to update bot .env:', e.message);
        return false;
    }
}

function getBotApiConfig() {
    const configuredUrl = (process.env.BOT_API_URL || '').trim();
    const baseUrl = configuredUrl.replace(/\/+$/, '');
    const token = (process.env.BOT_API_SECRET || process.env.BOT_API_TOKEN || '').trim();

    return {
        baseUrl,
        headers: {
            Accept: 'application/json',
            ...(token ? { 'X-Bot-Api-Key': token, Authorization: `Bearer ${token}` } : {})
        }
    };
}

async function getBotLiveState() {
    const adsData = readBotJson(path.join(BOT_DATA_DIR, 'obs-ads.json'), { items: [], activeId: null });
    const botSettings = readBotJson(path.join(BOT_DATA_DIR, 'bot-settings.json'), {});
    const activeAd = (adsData.items || []).find(ad => ad.id === adsData.activeId) || (adsData.items || [])[0] || null;
    let connectionError = null;

    try {
        const status = await botService.getBotStatus();
        return {
            online: status.online !== false,
            botUser: status.botUser || 'Connected',
            guildCount: status.guildCount || 0,
            guilds: status.guilds || [],
            trackedStages: status.trackedStages || [],
            advertisements: adsData.items || [],
            activeAdvertisement: activeAd,
            rotationIntervalMs: adsData.rotationIntervalMs || null,
            allowedInviteUsers: status.allowedInviteUsers || status.allowedInviteUserIds || readBotJson(path.join(BOT_DATA_DIR, 'allowed-invite-users.json'), []) || [],
            botSettings,
            ...status
        };
    } catch (error) {
        connectionError = error.message || 'Bot HTTP service is unreachable.';
        console.error('Bot status check failed:', error.message);
    }

    return {
        online: false,
        botUser: 'Offline / Standby',
        guildCount: 0,
        guilds: [],
        trackedStages: [],
        advertisements: adsData.items || [],
        activeAdvertisement: activeAd,
        rotationIntervalMs: adsData.rotationIntervalMs || null,
        allowedInviteUsers: readBotJson(path.join(BOT_DATA_DIR, 'allowed-invite-users.json'), []) || [],
        botSettings,
        connectionError
    };
}

// MONDAY-STARTING ISO DATE FOR THE WEEK CONTAINING THE GIVEN DATE
function getWeekStart(date) {
    const d = new Date(date);
    const dayOffset = (d.getDay() + 6) % 7;
    d.setHours(0, 0, 0, 0);
    d.setDate(d.getDate() - dayOffset);
    return d.toISOString().slice(0, 10);
}

// CONFIGURABLE FORM OPTIONS (RANK, HOUSE, SHIFT, ACTIVITY) MANAGED VIA /settings
const SETTINGS_CATEGORIES = ['ranks', 'houses', 'shifts', 'activities'];

const DEFAULT_SETTINGS = {
    checkInAccessUserIds: [],
    voiceActivityChannelMode: 'all',
    voiceActivityChannelIds: [],
    ranks: [
        { name: 'Mr. Sandman', order: 0, capacity: null, minDaysInGrade: null },
        { name: 'Realm God', order: 1, capacity: null, minDaysInGrade: null },
        { name: 'Drowsy Defender', order: 2, capacity: null, minDaysInGrade: null },
        { name: 'Dreamland Guard', order: 3, capacity: null, minDaysInGrade: 45 },
        { name: 'Nighty Knights', order: 4, capacity: null, minDaysInGrade: 30 },
        { name: 'Tired Esquire', order: 5, capacity: null, minDaysInGrade: 14 }
    ],
    houses: [
        { name: 'Stubo United', color: '#B29EFA' },
        { name: 'Penguin Force', color: '#90F8FF' },
        { name: 'Drowsy Operators', color: '#FF9B8E' }
    ],
    shifts: [
        { name: 'NA', color: '#7AADFF' },
        { name: 'EU', color: '#faa9a4' },
        { name: 'AU', color: '#FFC978' }
    ],
    activities: [
        { name: 'Active', color: '#E4FFE8' },
        { name: 'Semi-Active', color: '#FFF1C2' },
        { name: 'Inactive', color: '#F9C0BC' },
        { name: 'LOA', color: '#A9CAFF' }
    ],
    pageAccess: {},
    archivedPages: [],
    halloween: {
        enabled: false
    },
    christmas: {
        enabled: false
    },
    maintenance: {
        enabled: false,
        message: 'The website is currently undergoing scheduled maintenance. Please check back soon.'
    },
    webhooks: {
        url: '',
        housePointsUrl: '',
        eventsUrl: '',
        pdLogsUrl: '',
        notifyLoa: true,
        notifyStrikes: true,
        notifyFeedback: true,
        notifyApplications: true,
        notifyEvents: true,
        notifyHousePoints: true,
        notifyPdLogs: true,
        applicationsSecret: 'drowsy-apps-secret'
    },
    alerts: {
        inactivityDaysThreshold: 14,
        inactivityAttendanceThreshold: 2
    }
};

// FETCH THE SINGLE APP SETTINGS DOCUMENT, SEEDING DEFAULTS ON FIRST USE
async function getSettings() {
    let settingsDoc = await db.collection('settings').findOne({ _id: 'appSettings' });

    if (!settingsDoc) {
        settingsDoc = { _id: 'appSettings', ...DEFAULT_SETTINGS };
        await db.collection('settings').insertOne(settingsDoc);
    }

    return settingsDoc;
}

function isVoiceActivityChannelAllowed(settings, channelId) {
    if (settings.voiceActivityChannelMode !== 'selected') return true;
    return (settings.voiceActivityChannelIds || []).includes(String(channelId));
}

function buildColorMap(list) {
    return (list || []).reduce((map, item) => {
        map[item.name] = item.color || '';
        return map;
    }, {});
}

// CALCULATE EARNED STAFF BADGES (MILESTONES + SPECIAL COMMENDATIONS)
function calculateUserBadges(user, settings = {}) {
    if (!user) return [];
    const badges = [];
    const today = new Date();

    // 1. Tenure / Loyalty Milestones
    let daysInService = 0;
    if (user.hireDate) {
        const hire = new Date(user.hireDate);
        if (hire instanceof Date && !Number.isNaN(hire.valueOf())) {
            daysInService = Math.max(0, Math.floor((today - hire) / (1000 * 60 * 60 * 24)));
        }
    }

    if (daysInService >= 365) {
        badges.push({
            id: 'tenure-365',
            name: '1 Year Veteran',
            icon: '🥇',
            category: 'Tenure',
            description: 'Served in Drowsy Vocals for over 365 days',
            tier: 'gold'
        });
    } else if (daysInService >= 100) {
        badges.push({
            id: 'tenure-100',
            name: 'Century Staff',
            icon: '🥈',
            category: 'Tenure',
            description: 'Served in Drowsy Vocals for over 100 days',
            tier: 'silver'
        });
    } else if (daysInService >= 30) {
        badges.push({
            id: 'tenure-30',
            name: '30-Day Veteran',
            icon: '🥉',
            category: 'Tenure',
            description: 'Served in Drowsy Vocals for over 30 days',
            tier: 'bronze'
        });
    } else {
        badges.push({
            id: 'tenure-recruit',
            name: 'Fresh Recruit',
            icon: '🌱',
            category: 'Tenure',
            description: 'Newly inducted staff member of Drowsy Vocals',
            tier: 'common'
        });
    }

    // 2. Training & Certifications
    if (user.onboardingComplete) {
        badges.push({
            id: 'training-onboarding',
            name: 'Certified Staff',
            icon: '🎓',
            category: 'Training',
            description: 'Completed comprehensive staff onboarding',
            tier: 'blue'
        });
    }

    if (user.hostTrainingComplete) {
        badges.push({
            id: 'training-host',
            name: 'Stage Host',
            icon: '🎤',
            category: 'Training',
            description: 'Certified in stage hosting & audience engagement',
            tier: 'purple'
        });
    }

    // 3. Meeting Attendance Dedication
    const attendanceRecords = Array.isArray(user.attendance) ? user.attendance : [];
    const attendedCount = attendanceRecords.filter(r => r && r.attended).length;

    if (attendedCount >= 20) {
        badges.push({
            id: 'attendance-20',
            name: 'Iron Pillar',
            icon: '🛡️',
            category: 'Attendance',
            description: 'Attended 20+ weekly staff meetings',
            tier: 'gold'
        });
    } else if (attendedCount >= 10) {
        badges.push({
            id: 'attendance-10',
            name: 'Dedicated Guard',
            icon: '🛡️',
            category: 'Attendance',
            description: 'Attended 10+ weekly staff meetings',
            tier: 'silver'
        });
    } else if (attendedCount >= 5) {
        badges.push({
            id: 'attendance-5',
            name: 'Consistent Host',
            icon: '🎯',
            category: 'Attendance',
            description: 'Attended 5+ weekly staff meetings',
            tier: 'bronze'
        });
    }

    // 4. House Points Contribution
    const points = Number(user.housePoints) || 0;
    if (points >= 250) {
        badges.push({
            id: 'points-250',
            name: 'House Legend',
            icon: '👑',
            category: 'House Points',
            description: 'Earned 250+ lifetime house points for their team',
            tier: 'gold'
        });
    } else if (points >= 100) {
        badges.push({
            id: 'points-100',
            name: 'Century Contributor',
            icon: '💎',
            category: 'House Points',
            description: 'Earned 100+ lifetime house points for their team',
            tier: 'silver'
        });
    } else if (points >= 50) {
        badges.push({
            id: 'points-50',
            name: 'Point Pioneer',
            icon: '🏅',
            category: 'House Points',
            description: 'Earned 50+ lifetime house points for their team',
            tier: 'bronze'
        });
    }

    // 5. Conduct & Record
    const strikeCount = (user.strikes || []).reduce((sum, s) => sum + (Number(s.count) || 0), 0);
    if (strikeCount === 0 && daysInService >= 30) {
        badges.push({
            id: 'record-clean',
            name: 'Spotless Conduct',
            icon: '⭐',
            category: 'Conduct',
            description: 'Maintained a clean disciplinary record with 0 strikes',
            tier: 'gold'
        });
    }

    // 6. Promotion Readiness
    if (user.isPromotionReady) {
        badges.push({
            id: 'promo-ready',
            name: 'Promotion Ready',
            icon: '🚀',
            category: 'Advancement',
            description: 'Achieved required time in grade for promotion',
            tier: 'emerald'
        });
    }

    // 7. Custom Commendations / Special Awards
    if (Array.isArray(user.customBadges)) {
        user.customBadges.forEach((b) => {
            badges.push({
                id: b.id,
                name: b.name,
                icon: b.icon || '🌟',
                category: 'Special Commendation',
                description: b.description || 'Awarded by management',
                awardedBy: b.awardedByName || b.awardedBy || 'Management',
                awardedAt: b.awardedAt || '',
                isCustom: true,
                tier: 'special'
            });
        });
    }

    return badges;
}

// COMPUTE UPCOMING MILESTONE TRACKING PROGRESS
function getUserMilestoneProgress(user) {
    if (!user) return [];
    const today = new Date();
    const milestones = [];

    // 1. Tenure Milestone
    let daysInService = 0;
    if (user.hireDate) {
        const hire = new Date(user.hireDate);
        if (hire instanceof Date && !Number.isNaN(hire.valueOf())) {
            daysInService = Math.max(0, Math.floor((today - hire) / (1000 * 60 * 60 * 24)));
        }
    }
    let nextTenureTarget = 30;
    let nextTenureName = '30-Day Veteran (🥉)';
    if (daysInService >= 365) {
        nextTenureTarget = 365;
        nextTenureName = '1 Year Veteran (🥇) [Completed]';
    } else if (daysInService >= 100) {
        nextTenureTarget = 365;
        nextTenureName = '1 Year Veteran (🥇)';
    } else if (daysInService >= 30) {
        nextTenureTarget = 100;
        nextTenureName = 'Century Staff (🥈)';
    }
    const tenurePercent = Math.min(100, Math.round((daysInService / nextTenureTarget) * 100));
    milestones.push({
        title: 'Service Loyalty',
        icon: 'military_tech',
        current: daysInService,
        target: nextTenureTarget,
        unit: 'days',
        percent: tenurePercent,
        nextName: nextTenureName,
        isCompleted: daysInService >= 365
    });

    // 2. Attendance Milestone
    const attendanceRecords = Array.isArray(user.attendance) ? user.attendance : [];
    const attendedCount = attendanceRecords.filter(r => r && r.attended).length;
    let nextAttTarget = 5;
    let nextAttName = 'Consistent Host (🎯 5 Meetings)';
    if (attendedCount >= 20) {
        nextAttTarget = 20;
        nextAttName = 'Iron Pillar (🛡️ 20 Meetings) [Completed]';
    } else if (attendedCount >= 10) {
        nextAttTarget = 20;
        nextAttName = 'Iron Pillar (🛡️ 20 Meetings)';
    } else if (attendedCount >= 5) {
        nextAttTarget = 10;
        nextAttName = 'Dedicated Guard (🛡️ 10 Meetings)';
    }
    const attPercent = Math.min(100, Math.round((attendedCount / nextAttTarget) * 100));
    milestones.push({
        title: 'Meeting Attendance',
        icon: 'how_to_reg',
        current: attendedCount,
        target: nextAttTarget,
        unit: 'meetings',
        percent: attPercent,
        nextName: nextAttName,
        isCompleted: attendedCount >= 20
    });

    // 3. House Points Milestone
    const points = Number(user.housePoints) || 0;
    let nextPointsTarget = 50;
    let nextPointsName = 'Point Pioneer (🏅 50 Pts)';
    if (points >= 250) {
        nextPointsTarget = 250;
        nextPointsName = 'House Legend (👑 250 Pts) [Completed]';
    } else if (points >= 100) {
        nextPointsTarget = 250;
        nextPointsName = 'House Legend (👑 250 Pts)';
    } else if (points >= 50) {
        nextPointsTarget = 100;
        nextPointsName = 'Century Contributor (💎 100 Pts)';
    }
    const pointsPercent = Math.min(100, Math.round((points / nextPointsTarget) * 100));
    milestones.push({
        title: 'House Points',
        icon: 'stars',
        current: points,
        target: nextPointsTarget,
        unit: 'pts',
        percent: pointsPercent,
        nextName: nextPointsName,
        isCompleted: points >= 250
    });

    return milestones;
}

// PARSE A RANK CAPACITY INPUT: BLANK MEANS UNLIMITED SLOTS
function parseCapacity(value) {
    if (value === undefined || value === null || value === '') return null;
    const parsed = Number(value);
    return Number.isFinite(parsed) && parsed >= 0 ? Math.floor(parsed) : null;
}

// PARSE POSITIVE INTEGER (E.G. MIN DAYS IN GRADE)
function parsePositiveInt(value) {
    if (value === undefined || value === null || value === '') return null;
    const parsed = Number(value);
    return Number.isFinite(parsed) && parsed >= 0 ? Math.floor(parsed) : null;
}

const HISTORY_PAGE_SIZE = 10;

function parseHistoryPage(value) {
    const parsed = Number.parseInt(value, 10);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : 1;
}

function buildHistoryPagination(totalItems, requestedPage, path, label) {
    const totalPages = Math.max(1, Math.ceil(totalItems / HISTORY_PAGE_SIZE));
    const currentPage = requestedPage > totalPages ? 1 : Math.max(requestedPage, 1);
    const pageNumbers = [...new Set([1, totalPages, currentPage - 1, currentPage, currentPage + 1])]
        .filter((pageNumber) => pageNumber >= 1 && pageNumber <= totalPages)
        .sort((a, b) => a - b);
    const startItem = totalItems ? ((currentPage - 1) * HISTORY_PAGE_SIZE) + 1 : 0;
    const endItem = totalItems ? Math.min(currentPage * HISTORY_PAGE_SIZE, totalItems) : 0;

    return {
        currentPage,
        totalPages,
        totalItems,
        pageSize: HISTORY_PAGE_SIZE,
        pageNumbers,
        startItem,
        endItem,
        hasPrevious: currentPage > 1,
        hasNext: currentPage < totalPages,
        path,
        label
    };
}

async function getDeletedUserStrikes(discordId) {
    const history = await db.collection('deletedUserHistory').findOne(
        { discordId },
        { projection: { strikes: 1 } }
    );
    return Array.isArray(history?.strikes) ? history.strikes : [];
}

async function archiveDeletedUserStrikes(user, deletedBy) {
    const discordId = user.login?.discordId;
    if (!discordId) {
        throw new Error('Cannot archive strike history without a Discord ID.');
    }

    await db.collection('deletedUserHistory').updateOne(
        { discordId },
        {
            $set: {
                discordId,
                strikes: Array.isArray(user.strikes) ? user.strikes : [],
                displayName: user.displayName || user.discordUser || discordId,
                deletedAt: new Date().toISOString().slice(0, 19),
                deletedBy
            }
        },
        { upsert: true }
    );
}

// HEALTH CHECK
app.get('/health', (req, res) => {
    res.status(!shuttingDown && isDatabaseReady ? 200 : 503).json({
        status: !shuttingDown && isDatabaseReady ? 'ok' : 'database_unavailable'
    });
});

// SPLASH PAGE DOES NOT REQUIRE DATABASE ACCESS
app.get('/', (req, res) => {
    // The splash would swallow one-off messages (e.g. a wrong password), so show the login form instead.
    if (res.locals.success_msg.length || res.locals.error_msg.length) return res.render('pages/index');
    res.render('pages/splash');
});

app.get('/privacy', (req, res) => {
    res.render('pages/privacy');
});

app.get('/terms', (req, res) => {
    res.render('pages/terms', { termsVersion: TERMS_VERSION });
});

app.post('/terms/accept', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !req.session.currentuser) return res.redirect('/');
    if (req.body.acceptTerms !== 'yes') {
        req.flash('error_msg', 'You must confirm acceptance to continue using your account.');
        return res.redirect('/terms');
    }

    try {
        const result = await db.collection('users').updateOne(
            { 'login.discordId': req.session.currentuser },
            {
                $set: {
                    termsAcceptance: {
                        version: TERMS_VERSION,
                        acceptedAt: new Date().toISOString()
                    }
                }
            }
        );
        if (!result.matchedCount) {
            req.flash('error_msg', 'We could not find your account to record acceptance. Please sign in again.');
            return res.redirect('/logout');
        }
        req.session.termsAcceptedVersion = TERMS_VERSION;
        await writeAudit(req, 'Accepted Terms of Service', `Accepted Terms of Service version ${TERMS_VERSION}`);
        req.flash('success_msg', 'Terms accepted. You can now continue using your account.');
        res.redirect('/dashboard');
    } catch (error) {
        console.error('Terms acceptance could not be recorded:', error);
        req.flash('error_msg', 'We could not record your acceptance. Please try again.');
        res.redirect('/terms');
    }
});

// LOGIN PAGE DOES NOT REQUIRE DATABASE ACCESS
app.get('/index', (req, res) => {
    if (req.query.splash !== '1') return res.redirect('/');
    res.render('pages/index');
});

// CONNECT TO MONGODB WITHOUT BLOCKING THE WEB SERVER STARTUP
function connectDB() {
    if (shuttingDown || isDatabaseReady || connectPromise) {
        return connectPromise || Promise.resolve();
    }

    if (!mongoUri || !dbname) {
        isDatabaseReady = false;
        return Promise.resolve();
    }

    connectPromise = (async () => {
        try {
            if (!mongoClient) {
                mongoClient = new MongoClient(mongoUri, {
                    tls: mongoTlsEnabled,
                    serverSelectionTimeoutMS: 10000,
                    connectTimeoutMS: 10000,
                    maxPoolSize: 20,
                    minPoolSize: 0
                });
            }

            await mongoClient.connect();
            const nextDb = mongoClient.db(dbname);
            await nextDb.command({ ping: 1 });

            if (shuttingDown) {
                await mongoClient.close();
                mongoClient = null;
                db = null;
                isDatabaseReady = false;
                return;
            }

            db = nextDb;
            await Promise.all([
                nextDb.collection('voiceActivitySessions').createIndex({ sessionId: 1 }, { unique: true }),
                nextDb.collection('voiceActivitySessions').createIndex({ userId: 1, startedAt: -1 }),
                nextDb.collection('voiceActivitySessions').createIndex({ channelId: 1, startedAt: -1 }),
                nextDb.collection('voiceActivitySessions').createIndex({ receivedAt: -1 }),
                nextDb.collection('passwordResetTokens').createIndex({ discordId: 1 }, { unique: true }),
                nextDb.collection('passwordResetTokens').createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
                nextDb.collection('privacyRequests').createIndex({ expireAt: 1 }, { expireAfterSeconds: 0 })
            ]);
            isDatabaseReady = true;
            startLiveUpdates();
            processPrivacyRetention();
            console.log('Connected successfully to MongoDB');
        } catch (error) {
            isDatabaseReady = false;
            db = null;
            console.error('MongoDB connection failed:', error.message);

            try {
                await mongoClient?.close();
            } catch (closeError) {
                console.error('MongoDB close failed:', closeError.message);
            }

            mongoClient = null;

            if (!shuttingDown) {
                reconnectTimer = setTimeout(() => {
                    reconnectTimer = null;
                    connectDB();
                }, 5000);
            }
        }
    })().finally(() => {
        connectPromise = null;
    });

    return connectPromise;
}

// USER SIGN-UP (RESTRICTED TO GODS / DEVELOPERS)
app.post('/signUp', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'You are not authorized to create accounts directly.');
        return res.redirect('/');
    }

    const { discordId, password, accountType } = req.body;
    const cleanDiscordId = (discordId || '').toString().trim();
    const cleanPassword = (password || '').toString();

    if (!cleanDiscordId || !cleanPassword || cleanPassword.length < 8) {
        req.flash('error_msg', 'Discord ID and a password of at least 8 characters are required.');
        return res.redirect('/roster');
    }

    try {
        const existingUser = await db.collection('users').findOne({ 'login.discordId': cleanDiscordId });

        if (existingUser) {
            req.flash('error_msg', 'User Already Exists.');
            return res.redirect('/roster');
        }

        const hash = await bcrypt.hash(cleanPassword, saltRounds);
        const newUser = {
            login: { discordId: cleanDiscordId, password: hash },
            accountType: (accountType || 'Tired Esquire').toString(),
            strikes: await getDeletedUserStrikes(cleanDiscordId),
            created: new Date().toISOString().slice(0, 19)
        };

        await db.collection('users').insertOne(newUser);
        await writeAudit(req, 'Created user account', `${cleanDiscordId} (${accountType})`);
        req.flash('success_msg', 'User created successfully!');
        res.redirect('/roster');
    } catch (error) {
        console.error('Error during sign-up:', error);
        req.flash('error_msg', 'Unable to create user.');
        res.redirect('/roster');
    }
});

// ADD USER (MANAGEMENT ONLY)
app.post('/add-user', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to add staff members.');
        return res.redirect('/roster');
    }

    const {
        discordId,
        displayName,
        discordUser,
        accountType,
        hireDate,
        lastPromotion,
        password,
        house,
        shift,
        housePoints = 0,
        activity = 'Active',
        weeksActivity = 0,
        onboardingComplete,
        hostTrainingComplete
    } = req.body;

    const cleanDiscordId = (discordId || '').toString().trim();
    const cleanPassword = (password || '').toString();
    const cleanDisplayName = (displayName || '').toString().trim();
    const cleanAccountType = (accountType || '').toString().trim();

    if (!cleanDiscordId || !cleanDisplayName || !cleanPassword) {
        req.flash('error_msg', 'Discord ID, Display Name, and Password are required.');
        return res.redirect('/roster');
    }

    if (cleanPassword.length < 8) {
        req.flash('error_msg', 'Password must be at least 8 characters long.');
        return res.redirect('/roster');
    }

    // Only Gods / Developers can create other God accounts
    if (GOD_ROLES.includes(cleanAccountType) && !hasGodAccess(req)) {
        req.flash('error_msg', 'You do not have permission to create God-level accounts.');
        return res.redirect('/roster');
    }

    try {
        const existingUser = await db.collection('users').findOne({ 'login.discordId': cleanDiscordId });

        if (existingUser) {
            req.flash('error_msg', 'A user with that Discord ID already exists.');
            return res.redirect('/roster');
        }

        const hash = await bcrypt.hash(cleanPassword, saltRounds);
        const newUser = {
            login: { discordId: cleanDiscordId, password: hash },
            displayName: cleanDisplayName,
            discordUser: (discordUser || '').toString().trim(),
            accountType: cleanAccountType,
            hireDate: hireDate || new Date().toISOString().slice(0, 10),
            lastPromotion: hireDate || new Date().toISOString().slice(0, 10),
            house: (house || '').toString(),
            housePoints: Number(housePoints) || 0,
            activity: (activity || 'Active').toString(),
            weeksActivity: Number(weeksActivity) || 0,
            shift: (shift || '').toString(),
            onboardingComplete: Boolean(onboardingComplete),
            hostTrainingComplete: Boolean(hostTrainingComplete),
            strikes: await getDeletedUserStrikes(cleanDiscordId),
            created: new Date().toISOString().slice(0, 19)
        };

        await db.collection('users').insertOne(newUser);
        await writeAudit(req, 'Added Staff Member', `${cleanDisplayName} (${cleanDiscordId}) - ${cleanAccountType}`);
        sendPdLogsWebhook('# 👋 Staff Added 👋', 0x22C55E, [
            { name: 'Staff Member', value: `${cleanDisplayName} (<@${cleanDiscordId}>)`, inline: true },
            { name: 'Rank', value: cleanAccountType || 'Unassigned', inline: true },
            { name: 'Added By', value: `<@${req.session.currentuser}>`, inline: true }
        ]);
        req.flash('success_msg', `Added ${cleanDisplayName} to the roster.`);
        res.redirect('/roster');
    } catch (error) {
        console.error('Error during adding user:', error);
        req.flash('error_msg', 'Unable to add user.');
        res.redirect('/roster');
    }
});

// ADD HOST (MANAGEMENT ONLY) - hosts are roster records with no login account
app.post('/add-host', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to add hosts.');
        return res.redirect('/roster');
    }

    const clean = (value) => (value || '').toString().trim();
    const displayName = clean(req.body.displayName);
    const discordId = clean(req.body.discordId);

    if (!displayName) {
        req.flash('error_msg', 'Host display name is required.');
        return res.redirect('/roster');
    }

    try {
        if (discordId && await db.collection('hosts').findOne({ discordId })) {
            req.flash('error_msg', 'A host with that Discord ID already exists.');
            return res.redirect('/roster');
        }

        await db.collection('hosts').insertOne({
            displayName,
            discordId,
            discordUser: clean(req.body.discordUser),
            hireDate: clean(req.body.hireDate) || new Date().toISOString().slice(0, 10),
            house: clean(req.body.house),
            shift: clean(req.body.shift),
            notes: clean(req.body.notes),
            created: new Date().toISOString().slice(0, 19)
        });
        await writeAudit(req, 'Added Host', displayName);
        req.flash('success_msg', `Added host ${displayName} to the roster.`);
    } catch (error) {
        console.error('Error adding host:', error);
        req.flash('error_msg', 'Unable to add host.');
    }
    res.redirect('/roster');
});

// REMOVE HOST (MANAGEMENT ONLY)
app.post('/remove-host', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to remove hosts.');
        return res.redirect('/roster');
    }

    if (!ObjectId.isValid((req.body.hostId || '').toString())) {
        req.flash('error_msg', 'Invalid host.');
        return res.redirect('/roster');
    }

    try {
        const host = await db.collection('hosts').findOneAndDelete({ _id: new ObjectId(req.body.hostId.toString()) });
        const removed = host?.value || host;
        await writeAudit(req, 'Removed Host', removed?.displayName || req.body.hostId);
        req.flash('success_msg', 'Host removed.');
    } catch (error) {
        console.error('Error removing host:', error);
        req.flash('error_msg', 'Unable to remove host.');
    }
    res.redirect('/roster');
});

// UPDATE USER (MANAGEMENT ONLY)
app.post('/update-user', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to edit staff members.');
        return res.redirect('/roster');
    }

    const {
        originalDiscordId,
        discordId,
        displayName,
        discordUser,
        accountType,
        hireDate,
        lastPromotion,
        password,
        house,
        housePoints,
        activity,
        weeksActivity,
        shift,
        onboardingComplete,
        hostTrainingComplete
    } = req.body;

    const cleanOriginalId = (originalDiscordId || '').toString().trim();
    const cleanDiscordId = (discordId || '').toString().trim();
    const cleanAccountType = (accountType || '').toString().trim();
    const cleanDisplayName = (displayName || '').toString().trim();

    try {
        if (!cleanOriginalId || !cleanDiscordId) {
            req.flash('error_msg', 'Discord ID is required.');
            return res.redirect('/roster');
        }

        const existingUser = await db.collection('users').findOne({ 'login.discordId': cleanOriginalId });
        if (!existingUser) {
            req.flash('error_msg', 'User not found.');
            return res.redirect('/roster');
        }

        // Restrict modifications to/from God roles to God accounts only
        const isTargetGod = GOD_ROLES.includes(existingUser.accountType) || Boolean(existingUser.isDeveloper);
        const isSettingGod = GOD_ROLES.includes(cleanAccountType);
        if ((isTargetGod || isSettingGod) && !hasGodAccess(req)) {
            req.flash('error_msg', 'Only Realm Gods, Mr. Sandman, or Developers can manage God-level accounts.');
            return res.redirect('/roster');
        }

        if (cleanDiscordId !== cleanOriginalId) {
            const duplicateUser = await db.collection('users').findOne({ 'login.discordId': cleanDiscordId });
            if (duplicateUser) {
                req.flash('error_msg', 'That new Discord ID is already taken by another user.');
                return res.redirect('/roster');
            }
        }

        const isPromotion = existingUser.accountType !== cleanAccountType;
        const datePattern = /^\d{4}-\d{2}-\d{2}$/;
        const cleanHireDate = (hireDate || '').toString().trim();
        const cleanLastPromotion = (lastPromotion || '').toString().trim();
        const isValidDate = (dateValue) => {
            if (!dateValue) return true;
            if (!datePattern.test(dateValue)) return false;
            const parsedDate = new Date(`${dateValue}T00:00:00Z`);
            return !Number.isNaN(parsedDate.valueOf())
                && parsedDate.toISOString().slice(0, 10) === dateValue;
        };
        if (!isValidDate(cleanHireDate) || !isValidDate(cleanLastPromotion)) {
            req.flash('error_msg', 'Join and promotion/demotion dates must be valid dates.');
            return res.redirect('/roster');
        }

        const nextLastPromotion = cleanLastPromotion
            || (isPromotion ? new Date().toISOString().slice(0, 10) : (existingUser.lastPromotion || null));

        const updateDoc = {
            $set: {
                'login.discordId': cleanDiscordId,
                displayName: cleanDisplayName,
                discordUser: (discordUser || '').toString().trim(),
                accountType: cleanAccountType,
                hireDate: cleanHireDate || existingUser.hireDate,
                lastPromotion: nextLastPromotion,
                house: house === undefined ? (existingUser.house || '') : (house || '').toString(),
                shift: (shift || '').toString(),
                housePoints: housePoints === undefined
                    ? (Number(existingUser.housePoints) || 0)
                    : (Number(housePoints) || 0),
                activity: (activity || 'Active').toString(),
                weeksActivity: Number(weeksActivity) || 0,
                onboardingComplete: Boolean(onboardingComplete),
                hostTrainingComplete: Boolean(hostTrainingComplete)
            }
        };

        if (password && password.toString().trim()) {
            const cleanPassword = password.toString().trim();
            if (cleanPassword.length < 8) {
                req.flash('error_msg', 'Updated password must be at least 8 characters.');
                return res.redirect('/roster');
            }
            const hash = await bcrypt.hash(cleanPassword, saltRounds);
            updateDoc.$set['login.password'] = hash;
        }

        if (req.body.forcePasswordReset === 'on') {
            updateDoc.$set.mustResetPassword = true;
        }

        await db.collection('users').updateOne(
            { 'login.discordId': cleanOriginalId },
            updateDoc
        );

        const dateChanges = [];
        if (cleanHireDate && cleanHireDate !== existingUser.hireDate) {
            dateChanges.push(`join date ${existingUser.hireDate || 'unset'} -> ${cleanHireDate}`);
        }
        if (cleanLastPromotion && cleanLastPromotion !== existingUser.lastPromotion) {
            dateChanges.push(`promotion/demotion date ${existingUser.lastPromotion || 'unset'} -> ${cleanLastPromotion}`);
        }
        const auditDetails = `${cleanDisplayName} (${cleanOriginalId} -> ${cleanDiscordId})${dateChanges.length ? `; ${dateChanges.join('; ')}` : ''}`;
        await writeAudit(req, 'Updated Staff Member', auditDetails);
        if (isPromotion) {
            const rankChangeType = getRankChangeType(existingUser.accountType, cleanAccountType);
            sendPdLogsWebhook(
                rankChangeType === 'promotion' ? '# ⬆️ Staff Promoted ⬆️' : 'Staff Demoted',
                rankChangeType === 'promotion' ? 0x3B82F6 : 0xF97316,
                [
                    { name: 'Staff Member', value: `${cleanDisplayName} (<@${cleanDiscordId}>)`, inline: true },
                    { name: 'Previous Rank', value: existingUser.accountType || 'Unassigned', inline: true },
                    { name: 'New Rank', value: cleanAccountType || 'Unassigned', inline: true },
                    { name: 'Changed By', value: `<@${req.session.currentuser}>`, inline: true }
                ]
            );
            const rankDmMessage = [
                rankChangeType === 'promotion' ? '🎉 You have been promoted in Drowsy Vocals.' : '📣 Your rank has been updated in Drowsy Vocals.',
                `Previous rank: ${existingUser.accountType || 'Unassigned'}`,
                `New rank: ${cleanAccountType || 'Unassigned'}`,
                `Changed by: <@${req.session.currentuser}>`
            ].join('\n');
            sendBotDirectMessage(cleanDiscordId, rankDmMessage)
                .catch((error) => console.error('Failed to send rank update DM:', error.message));
        }
        req.flash('success_msg', `Updated profile for ${cleanDisplayName}.`);
        res.redirect('/roster');
    } catch (error) {
        console.error('Error during user update:', error);
        req.flash('error_msg', 'Unable to update user.');
        res.redirect('/roster');
    }
});

// REQUIRE PASSWORD RESET FOR SELECTED USERS (MANAGEMENT ONLY)
app.post('/force-password-reset-bulk', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to require password resets.');
        return res.redirect('/roster');
    }

    const submittedIds = Array.isArray(req.body.resetUsers) ? req.body.resetUsers : [req.body.resetUsers];
    const discordIds = [...new Set(
        submittedIds
            .filter((discordId) => typeof discordId === 'string')
            .map((discordId) => discordId.trim())
            .filter(Boolean)
    )];

    if (!discordIds.length) {
        req.flash('error_msg', 'Select at least one user for a password reset.');
        return res.redirect('/roster');
    }

    try {
        const result = await db.collection('users').updateMany(
            { 'login.discordId': { $in: discordIds } },
            { $set: { mustResetPassword: true } }
        );

        await writeAudit(req, 'Required bulk password resets', `${result.matchedCount} user account(s) marked for password reset.`);
        req.flash('success_msg', `${result.matchedCount} user account(s) will be required to reset their password on next sign-in.`);
        res.redirect('/roster');
    } catch (error) {
        console.error('Error requiring bulk password resets:', error);
        req.flash('error_msg', 'Unable to require password resets right now.');
        res.redirect('/roster');
    }
});

// PROMOTE USER (MANAGEMENT ONLY)
app.post('/promote-user', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to change staff ranks.');
        return res.redirect('/roster');
    }

    const { discordId, accountType, effectiveDate, rankActionType } = req.body;
    const cleanDiscordId = (discordId || '').toString().trim();
    const cleanAccountType = (accountType || '').toString().trim();

    try {
        const settings = await getSettings();
        const allowedRanks = settings.ranks.map((rank) => rank.name);

        if (!cleanDiscordId || !allowedRanks.includes(cleanAccountType)) {
            req.flash('error_msg', 'Invalid user or rank specified.');
            return res.redirect('/roster');
        }

        const user = await db.collection('users').findOne({ 'login.discordId': cleanDiscordId });
        if (!user) {
            req.flash('error_msg', 'User not found.');
            return res.redirect('/roster');
        }

        // Restrict God-level promotions to God accounts
        if ((GOD_ROLES.includes(cleanAccountType) || GOD_ROLES.includes(user.accountType)) && !hasGodAccess(req)) {
            req.flash('error_msg', 'Only Realm Gods, Mr. Sandman, or Developers can grant or change God-level ranks.');
            return res.redirect('/roster');
        }

        if (user.accountType === cleanAccountType) {
            return res.redirect('/roster');
        }

        const promotionDate = effectiveDate || new Date().toISOString().slice(0, 10);

        await db.collection('users').updateOne(
            { 'login.discordId': cleanDiscordId },
            {
                $set: {
                    accountType: cleanAccountType,
                    lastPromotion: promotionDate
                }
            }
        );

        if (req.session.currentuser === cleanDiscordId) {
            req.session.accountType = cleanAccountType;
        }

        const isPromotion = getRankChangeType(user.accountType, cleanAccountType) === 'promotion';
        await writeAudit(req, isPromotion ? 'Promoted User' : 'Demoted User', `${user.displayName || cleanDiscordId}: ${user.accountType} -> ${cleanAccountType}`);
        sendPdLogsWebhook(isPromotion ? '# ⬆️Staff Promoted ⬆️' : '# ⬇️ Staff Demoted ⬇️', isPromotion ? 0x3B82F6 : 0xF97316, [
            { name: 'Staff Member', value: `${user.displayName || user.discordUser || cleanDiscordId} (<@${cleanDiscordId}>)`, inline: true },
            { name: 'Previous Rank', value: user.accountType || 'Unassigned', inline: true },
            { name: 'New Rank', value: cleanAccountType, inline: true },
            { name: 'Changed By', value: `<@${req.session.currentuser}>`, inline: true }
        ]);
        const rankDmMessage = [
            isPromotion ? '🎉 You have been promoted in Drowsy Vocals.' : '📣 Your rank has been updated in Drowsy Vocals.',
            `Previous rank: ${user.accountType || 'Unassigned'}`,
            `New rank: ${cleanAccountType || 'Unassigned'}`,
            `Changed by: <@${req.session.currentuser}>`
        ].join('\n');
        sendBotDirectMessage(cleanDiscordId, rankDmMessage)
            .catch((error) => console.error('Failed to send promotion/demotion DM:', error.message));
        req.flash('success_msg', `${user.displayName || cleanDiscordId} is now ${cleanAccountType}.`);
        res.redirect('/roster');
    } catch (error) {
        console.error('Error during user promotion:', error);
        req.flash('error_msg', 'Unable to update rank.');
        res.redirect('/roster');
    }
});

// ADD STRIKE
app.post('/add-strike', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to issue strikes.');
        return res.redirect('/roster');
    }

    const { discordId, count, reason } = req.body;
    const strikeCount = Number(count);
    const trimmedReason = (reason || '').toString().trim();

    if (!discordId || !trimmedReason || !Number.isInteger(strikeCount) || strikeCount < 1 || strikeCount > 3) {
        req.flash('error_msg', 'A valid strike count (1-3) and reason are required.');
        return res.redirect('/roster');
    }

    try {
        const user = await db.collection('users').findOne({ 'login.discordId': discordId });
        if (!user) return res.redirect('/roster');

        const strike = {
            id: crypto.randomUUID(),
            count: strikeCount,
            reason: trimmedReason,
            issuedBy: req.session.currentuser,
            date: new Date().toISOString().slice(0, 19)
        };

        await db.collection('users').updateOne(
            { 'login.discordId': discordId },
            { $push: { strikes: strike } }
        );

        sendDiscordWebhook({
            title: '⚠️ Staff Strike Issued',
            color: 0xEF4444,
            fields: [
                { name: 'Staff Member', value: `${user.displayName || user.discordUser || discordId} (<@${discordId}>)`, inline: true },
                { name: 'Strike Count', value: `+${strikeCount}`, inline: true },
                { name: 'Issued By', value: `<@${req.session.currentuser}>`, inline: true },
                { name: 'Reason', value: trimmedReason }
            ]
        }, 'strikes');
        const strikeMessage = [
            `⚠️ A ${strikeCount}-strike action was added to your account.`,
            `Reason: ${trimmedReason}`,
            `Issued by: <@${req.session.currentuser}>`
        ].join('\n');
        sendBotDirectMessage(discordId, strikeMessage)
            .catch((dmError) => console.error('Failed to send strike-issued DM:', dmError.message));

        req.flash('success_msg', 'Strike issued successfully.');
        res.redirect('/roster');
    } catch (error) {
        console.error('Error adding strike:', error);
        res.redirect('/roster');
    }
});

// REMOVE STRIKE
app.post('/remove-strike', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to remove strikes.');
        return res.redirect('/roster');
    }

    const { discordId, strikeId } = req.body;
    if (!discordId || !strikeId) return res.redirect('/roster');

    try {
        const user = await db.collection('users').findOne(
            { 'login.discordId': discordId, 'strikes.id': strikeId },
            { projection: { displayName: 1, discordUser: 1, strikes: 1 } }
        );
        const removedStrike = (user?.strikes || []).find((strike) => strike.id === strikeId);

        await db.collection('users').updateOne(
            { 'login.discordId': discordId },
            { $pull: { strikes: { id: strikeId } } }
        );
        await writeAudit(req, 'Removed Strike', `Removed strike ${strikeId} from ${discordId}`);
        const strikeRemovedMessage = [
            '✅ A strike was removed from your account.',
            removedStrike?.reason ? `Previous reason: ${removedStrike.reason}` : '',
            `Removed by: <@${req.session.currentuser}>`
        ].filter(Boolean).join('\n');
        sendBotDirectMessage(discordId, strikeRemovedMessage)
            .catch((dmError) => console.error('Failed to send strike-removed DM:', dmError.message));
        req.flash('success_msg', 'Strike removed.');
        res.redirect('/roster');
    } catch (error) {
        console.error('Error removing strike:', error);
        req.flash('error_msg', 'Unable to remove strike.');
        res.redirect('/roster');
    }
});

// TOGGLE ACCOUNT SUSPENSION
app.post('/toggle-suspension', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to suspend accounts.');
        return res.redirect('/roster');
    }

    const discordId = (req.body.discordId || '').toString().trim();
    const currentUserId = (req.session.currentuser || '').toString().trim();
    if (!discordId) {
        req.flash('error_msg', 'A user account must be selected.');
        return res.redirect('/roster');
    }
    if (discordId === currentUserId) {
        req.flash('error_msg', 'You cannot suspend your own account.');
        return res.redirect('/roster');
    }

    try {
        const user = await db.collection('users').findOne({ 'login.discordId': discordId });
        if (!user) {
            req.flash('error_msg', 'User account not found.');
            return res.redirect('/roster');
        }

        const suspended = !Boolean(user.suspended);
        await db.collection('users').updateOne(
            { 'login.discordId': discordId },
            { $set: { suspended } }
        );
        await writeAudit(req, suspended ? 'Suspended User Account' : 'Unsuspended User Account', `${user.displayName || user.discordUser || discordId} (${discordId})`);
        const suspensionMessage = [
            suspended ? '⛔ Your account has been suspended.' : '✅ Your account suspension has been lifted.',
            `Updated by: <@${req.session.currentuser}>`,
            suspended ? 'Contact management if you need to appeal this action.' : ''
        ].filter(Boolean).join('\n');
        sendBotDirectMessage(discordId, suspensionMessage)
            .catch((dmError) => console.error('Failed to send suspension DM:', dmError.message));
        req.flash('success_msg', `${user.displayName || discordId} has been ${suspended ? 'suspended' : 'unsuspended'}.`);
    } catch (error) {
        console.error('Error toggling account suspension:', error);
        req.flash('error_msg', 'Unable to update account suspension.');
    }

    res.redirect('/roster');
});

// SUBMIT STRIKE APPEAL (STAFF MEMBER ONLY)
app.post('/account/appeal-strike', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    const { strikeId, reason } = req.body;
    const cleanReason = (reason || '').toString().trim();

    if (!strikeId || !cleanReason || cleanReason.length < 10) {
        req.flash('error_msg', 'Please provide a detailed explanation of at least 10 characters for your appeal.');
        return res.redirect('/account');
    }

    try {
        const user = await db.collection('users').findOne({ 'login.discordId': req.session.currentuser });
        const strike = (user?.strikes || []).find(s => s.id === strikeId);

        if (!strike) {
            req.flash('error_msg', 'Strike not found on your record.');
            return res.redirect('/account');
        }

        const appealObj = {
            id: crypto.randomUUID(),
            strikeId,
            strikeReason: strike.reason,
            strikeCount: strike.count,
            strikeDate: strike.date,
            applicantDiscordId: req.session.currentuser,
            applicantName: user.displayName || user.discordUser || req.session.currentuser,
            explanation: cleanReason,
            status: 'Pending',
            submittedAt: new Date().toISOString()
        };

        await db.collection('strikeAppeals').insertOne(appealObj);

        // Stamp strike with appeal pending
        await db.collection('users').updateOne(
            { 'login.discordId': req.session.currentuser, 'strikes.id': strikeId },
            { $set: { 'strikes.$.appealStatus': 'Pending' } }
        );

        sendDiscordWebhook({
            title: '⚖️ New Strike Appeal Submitted',
            color: 0x3B82F6,
            fields: [
                { name: 'Staff Member', value: `${appealObj.applicantName} (<@${req.session.currentuser}>)`, inline: true },
                { name: 'Original Strike', value: `${strike.count} Strike(s) - ${strike.reason}`, inline: true },
                { name: 'Appeal Statement', value: cleanReason }
            ]
        }, 'appeals');

        await writeAudit(req, 'Submitted Strike Appeal', `Appeal submitted for strike: ${strike.reason}`);
        req.flash('success_msg', 'Your appeal has been submitted for management review.');
        res.redirect('/account');
    } catch (e) {
        console.error('Error submitting strike appeal:', e);
        req.flash('error_msg', 'Failed to submit appeal.');
        res.redirect('/account');
    }
});

// VIEW STRIKE APPEALS (MANAGEMENT ONLY)
app.get('/appeals', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to review strike appeals.');
        return res.redirect('/dashboard');
    }

    try {
        const [appeals, users] = await Promise.all([
            db.collection('strikeAppeals').find().sort({ submittedAt: -1 }).toArray(),
            db.collection('users').find({}, { projection: { displayName: 1, discordUser: 1, 'login.discordId': 1 } }).toArray()
        ]);

        res.render('pages/appeals', {
            page: 'appeals',
            appeals
        });
    } catch (error) {
        console.error('Error loading appeals:', error);
        res.status(500).send('Error loading appeals.');
    }
});

// DECIDE ON STRIKE APPEAL (ACCEPT & REMOVE STRIKE, OR REJECT/UPHOLD)
app.post('/appeals/:appealId/decision', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'Unauthorized.');
        return res.redirect('/dashboard');
    }

    const { appealId } = req.params;
    const { decision, managerNote } = req.body;
    const allowedDecisions = ['Approved', 'Denied'];

    if (!ObjectId.isValid(appealId) || !allowedDecisions.includes(decision)) {
        req.flash('error_msg', 'Invalid appeal decision.');
        return res.redirect('/appeals');
    }

    try {
        const appeal = await db.collection('strikeAppeals').findOne({ _id: new ObjectId(appealId) });
        if (!appeal) {
            req.flash('error_msg', 'Appeal record not found.');
            return res.redirect('/appeals');
        }

        const reviewedAt = new Date().toISOString();
        const reviewerId = req.session.currentuser;

        await db.collection('strikeAppeals').updateOne(
            { _id: new ObjectId(appealId) },
            {
                $set: {
                    status: decision,
                    managerNote: (managerNote || '').toString().trim(),
                    reviewedBy: reviewerId,
                    reviewedAt
                }
            }
        );

        if (decision === 'Approved') {
            // Remove the strike from the user
            await db.collection('users').updateOne(
                { 'login.discordId': appeal.applicantDiscordId },
                { $pull: { strikes: { id: appeal.strikeId } } }
            );
        } else {
            // Update strike appealStatus to Denied
            await db.collection('users').updateOne(
                { 'login.discordId': appeal.applicantDiscordId, 'strikes.id': appeal.strikeId },
                { $set: { 'strikes.$.appealStatus': 'Denied' } }
            );
        }

        sendDiscordWebhook({
            title: decision === 'Approved' ? '✅ Strike Appeal Accepted' : '❌ Strike Appeal Denied',
            color: decision === 'Approved' ? 0x10B981 : 0xEF4444,
            fields: [
                { name: 'Staff Member', value: `${appeal.applicantName} (<@${appeal.applicantDiscordId}>)`, inline: true },
                { name: 'Decision', value: decision === 'Approved' ? 'Strike Overturned & Removed' : 'Strike Upheld', inline: true },
                { name: 'Reviewed By', value: `<@${reviewerId}>`, inline: true },
                { name: 'Manager Note', value: managerNote || 'No notes provided.' }
            ]
        }, 'appeals');

        await writeAudit(req, 'Decided Strike Appeal', `${decision} for ${appeal.applicantName} (Strike: ${appeal.strikeReason})`);
        createNotification(
            appeal.applicantDiscordId,
            'Strike appeal decision',
            `Your strike appeal was ${decision.toLowerCase()}.`,
            '/account'
        ).catch((error) => console.error('Failed to create appeal notification:', error.message));
        const appealDecisionMessage = [
            decision === 'Approved'
                ? '✅ Your strike appeal was approved and the strike was removed.'
                : '❌ Your strike appeal was denied and the strike remains on record.',
            `Reviewed by: <@${reviewerId}>`,
            managerNote ? `Manager note: ${managerNote}` : ''
        ].filter(Boolean).join('\n');
        sendBotDirectMessage(appeal.applicantDiscordId, appealDecisionMessage)
            .catch((dmError) => console.error('Failed to send appeal-decision DM:', dmError.message));
        req.flash('success_msg', `Appeal decision recorded: ${decision}.`);
        res.redirect('/appeals');
    } catch (e) {
        console.error('Error deciding strike appeal:', e);
        req.flash('error_msg', 'Failed to record appeal decision.');
        res.redirect('/appeals');
    }
});

// MARK WEEKLY MEETING ATTENDANCE FOR ALL USERS AT ONCE
app.post('/mark-attendance', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to record attendance.');
        return res.redirect('/roster');
    }

    const { week } = req.body;
    let { attendees } = req.body;

    if (!week) return res.redirect('/roster');
    if (!attendees) attendees = [];
    if (!Array.isArray(attendees)) attendees = [attendees];

    try {
        const allUsers = await db.collection('users')
            .find({}, { projection: { 'login.discordId': 1 } })
            .toArray();

        // Drop any existing record for this week before re-recording it.
        await db.collection('users').updateMany({}, { $pull: { attendance: { week } } });

        const recordedAt = new Date().toISOString().slice(0, 19);
        const bulkOps = allUsers.map((user) => ({
            updateOne: {
                filter: { 'login.discordId': user.login.discordId },
                update: {
                    $push: {
                        attendance: {
                            week,
                            attended: attendees.includes(user.login.discordId),
                            recordedBy: req.session.currentuser,
                            recordedAt
                        }
                    }
                }
            }
        }));

        if (bulkOps.length) {
            await db.collection('users').bulkWrite(bulkOps);
        }

        req.flash('success_msg', `Attendance saved for week of ${week}.`);
        await writeAudit(req, 'Saved attendance', `Week of ${week}`);
        res.redirect('/roster');
    } catch (error) {
        console.error('Error recording attendance:', error);
        res.redirect('/roster');
    }
});

// CLEAR THE CURRENT WEEK'S MEETING ATTENDANCE SO IT CAN BE RECORDED AGAIN
app.post('/reset-attendance', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to reset attendance.');
        return res.redirect('/roster');
    }

    const { week } = req.body;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(week || '')) return res.redirect('/roster');

    try {
        if (!hasGodAccess(req)) {
            const existingRequest = await db.collection('resetRequests').findOne({
                type: 'attendance',
                week,
                status: 'pending'
            });
            if (existingRequest) {
                req.flash('error_msg', 'A reset request for this attendance week is already pending approval.');
                return res.redirect('/roster');
            }
            await db.collection('resetRequests').insertOne({
                type: 'attendance',
                week,
                status: 'pending',
                requestedBy: req.session.currentuser,
                requestedAt: new Date()
            });
            req.flash('success_msg', 'Reset request submitted to Gods and Developers for approval.');
            return res.redirect('/roster');
        }

        await db.collection('users').updateMany({}, { $pull: { attendance: { week } } });
        await writeAudit(req, 'Reset attendance', `Week of ${week}`);
        req.flash('success_msg', `Attendance reset for week of ${week}.`);
        res.redirect('/roster');
    } catch (error) {
        console.error('Error resetting attendance:', error);
        req.flash('error_msg', 'Unable to reset attendance.');
        res.redirect('/roster');
    }
});

// ADD DAYS TO A YYYY-MM-DD DATE STRING, RETURNING A YYYY-MM-DD STRING
function addDays(dateStr, days) {
    const d = new Date(`${dateStr}T00:00:00`);
    d.setDate(d.getDate() + days);
    return d.toISOString().slice(0, 10);
}

// CHECK WHETHER A STORED DATE/TIMESTAMP FALLS WITHIN A YYYY-MM-DD RANGE (INCLUSIVE)
function isDateInWeek(dateStr, weekStart, weekEnd) {
    if (!dateStr) return false;
    const datePart = dateStr.toString().slice(0, 10);
    return datePart >= weekStart && datePart <= weekEnd;
}

// WEEKLY ANALYTICS REPORT
app.get('/reports', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to view reports.');
        return res.redirect('/dashboard');
    }

    try {
        const requestedWeek = /^\d{4}-\d{2}-\d{2}$/.test(req.query.week || '')
            ? getWeekStart(req.query.week)
            : getWeekStart(new Date());
        const weekStart = requestedWeek;
        const weekEnd = addDays(weekStart, 6);

        const users = await db.collection('users').find({}, { projection: { 'login.password': 0 } }).toArray();

        const displayNameOf = (user) => user.displayName || user.discordUser || user.login.discordId;

        const attendanceRecords = users.map((user) => (user.attendance || []).find((record) => record.week === weekStart));
        const attendanceTaken = attendanceRecords.some(Boolean);
        const attendedCount = attendanceRecords.filter((record) => record && record.attended).length;
        const absentStaff = users
            .filter((user, index) => attendanceRecords[index] && !attendanceRecords[index].attended)
            .map(displayNameOf);
        const notMarkedStaff = users
            .filter((user, index) => !attendanceRecords[index])
            .map(displayNameOf);

        const strikesThisWeek = [];
        let strikesIssuedCount = 0;

        const loaSubmitted = [];
        const loaReviewed = [];

        users.forEach((user) => {
            (user.strikes || []).forEach((strike) => {
                if (isDateInWeek(strike.date, weekStart, weekEnd)) {
                    strikesThisWeek.push({
                        displayName: displayNameOf(user),
                        count: strike.count,
                        reason: strike.reason
                    });
                    strikesIssuedCount += Number(strike.count) || 0;
                }
            });

            (user.loaRequests || []).forEach((request) => {
                if (isDateInWeek(request.requestedAt, weekStart, weekEnd)) {
                    loaSubmitted.push({
                        displayName: displayNameOf(user),
                        startDate: request.startDate,
                        endDate: request.endDate,
                        status: request.status
                    });
                }

                if (request.reviewedAt && isDateInWeek(request.reviewedAt, weekStart, weekEnd)) {
                    loaReviewed.push({
                        displayName: displayNameOf(user),
                        status: request.status,
                        reviewedBy: request.reviewedBy
                    });
                }
            });
        });

        const newHires = users
            .filter((user) => isDateInWeek(user.hireDate, weekStart, weekEnd))
            .map(displayNameOf);

        const promotions = users
            .filter((user) => user.lastPromotion
                && user.lastPromotion !== user.hireDate
                && isDateInWeek(user.lastPromotion, weekStart, weekEnd))
            .map((user) => ({ displayName: displayNameOf(user), accountType: user.accountType }));

        const houseTotals = {};
        users.forEach((user) => {
            if (!user.house || user.house.trim().toLowerCase() === 'exempt') return;
            houseTotals[user.house] = (houseTotals[user.house] || 0) + (Number(user.housePoints) || 0);
        });

        const activitySummary = {
            active: users.filter((user) => user.activity === 'Active').length,
            semiActive: users.filter((user) => user.activity === 'Semi-Active').length,
            inactive: users.filter((user) => user.activity === 'Inactive').length,
            loa: users.filter((user) => user.activity === 'LOA').length
        };

        await db.collection('reportHistory').updateOne({ weekStart }, { $set: { weekStart, totalStaff: users.length, attendedCount, attendanceTaken, strikesIssuedCount, activitySummary, generatedAt: new Date().toISOString().slice(0, 19) } }, { upsert: true });
        const reportHistory = await db.collection('reportHistory').find().sort({ weekStart: -1 }).limit(12).toArray();

        res.render('pages/reports', {
            page: 'reports',
            weekStart,
            weekEnd,
            previousWeek: addDays(weekStart, -7),
            nextWeek: addDays(weekStart, 7),
            totalStaff: users.length,
            attendanceTaken,
            attendedCount,
            absentStaff,
            notMarkedStaff,
            strikesThisWeek,
            strikesIssuedCount,
            loaSubmitted,
            loaReviewed,
            newHires,
            promotions,
            houseTotals,
            activitySummary,
            reportHistory
        });
    } catch (error) {
        console.error('Error generating weekly report:', error);
        res.status(500).send('Error generating weekly report.');
    }
});

// SETTINGS PAGE
app.get('/settings', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to view settings.');
        return res.redirect('/dashboard');
    }

    try {
        const [settings, developers, users, resetRequests] = await Promise.all([
            getSettings(),
            db.collection('users').find({ isDeveloper: true }, { projection: { displayName: 1, discordUser: 1, 'login.discordId': 1 } }).toArray(),
            db.collection('users').find({}, { projection: { displayName: 1, discordUser: 1, accountType: 1, mustResetPassword: 1, 'login.discordId': 1 } }).sort({ displayName: 1 }).toArray(),
            hasGodAccess(req)
                ? db.collection('resetRequests').find({ status: 'pending' }).sort({ requestedAt: 1 }).toArray()
                : []
        ]);
        const {
            templates: bingoTemplates,
            activeTemplateId: activeBingoTemplateId,
            activeTemplate: activeBingoTemplate
        } = getBingoTemplateConfig(settings);
        res.render('pages/settings', {
            page: 'settings',
            settings,
            developers,
            users,
            resetRequests,
            bingoTemplates,
            activeBingoTemplateId,
            activeBingoTemplate,
            pagePermissionOptions: PAGE_PERMISSION_OPTIONS,
            archivablePageOptions: ARCHIVABLE_PAGE_OPTIONS
        });
    } catch (error) {
        console.error('Error loading settings:', error);
        res.status(500).send('Error loading settings.');
    }
});

// UPDATE ROLE-BASED PAGE VISIBILITY. AN EMPTY LIST EXPLICITLY DENIES NON-PRIVILEGED ROLES.
app.post('/settings/page-access', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage page access.');
        return res.redirect('/settings');
    }

    try {
        const settings = await getSettings();
        const validRoles = new Set((settings.ranks || []).map((rank) => rank.name).filter(Boolean));
        const pageAccess = PAGE_PERMISSION_OPTIONS.reduce((permissions, page) => {
            const isConfigured = req.body[`pageAccessConfigured_${page.key}`] === 'true';
            if (!isConfigured) return permissions;

            const submittedRoles = req.body[`pageAccess_${page.key}`];
            const selectedRoles = Array.isArray(submittedRoles)
                ? submittedRoles
                : (submittedRoles ? [submittedRoles] : []);
            permissions[page.key] = [...new Set(
                selectedRoles
                    .map((role) => String(role).trim())
                    .filter((role) => validRoles.has(role))
            )];
            return permissions;
        }, {});

        const submittedPages = Array.isArray(req.body.archivedPages)
            ? req.body.archivedPages
            : (req.body.archivedPages ? [req.body.archivedPages] : []);
        const selectedPages = new Set(submittedPages.map((page) => String(page).trim()));
        const hiddenPages = ARCHIVABLE_PAGE_OPTIONS.filter((page) => selectedPages.has(page.key));
        const now = new Date().toISOString();

        await db.collection('settings').updateOne(
            { _id: 'appSettings' },
            {
                $set: {
                    pageAccess,
                    pageAccessUpdatedAt: now,
                    pageAccessUpdatedBy: req.session.currentuser,
                    archivedPages: hiddenPages.map((page) => page.key),
                    archivedPagesUpdatedAt: now,
                    archivedPagesUpdatedBy: req.session.currentuser
                }
            },
            { upsert: true }
        );
        await writeAudit(
            req,
            'Updated role-based page access',
            hiddenPages.length ? `Hidden pages: ${hiddenPages.map((page) => page.label).join(', ')}` : 'No pages hidden'
        );
        req.flash('success_msg', 'Page access saved.');
    } catch (error) {
        console.error('Error updating page access:', error);
        req.flash('error_msg', 'Unable to update page access.');
    }
    res.redirect('/settings#page-access');
});

app.post('/settings/reset-requests/:requestId/:decision', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage reset requests.');
        return res.redirect('/settings');
    }

    const requestId = (req.params.requestId || '').trim();
    const decision = (req.params.decision || '').trim().toLowerCase();
    if (!/^[a-f0-9]{24}$/i.test(requestId) || !['approve', 'reject'].includes(decision)) {
        req.flash('error_msg', 'Invalid reset request decision.');
        return res.redirect('/settings');
    }

    try {
        const request = await db.collection('resetRequests').findOne({ _id: new ObjectId(requestId), status: 'pending' });
        if (!request) {
            req.flash('error_msg', 'That reset request is no longer pending.');
            return res.redirect('/settings');
        }

        if (decision === 'approve') {
            if (request.type === 'attendance') {
                await db.collection('users').updateMany({}, { $pull: { attendance: { week: request.week } } });
            } else if (request.type === 'bingo') {
                await db.collection('users').updateMany({}, { $unset: { bingoProgress: '', bingoTotals: '' } });
            } else {
                req.flash('error_msg', 'Unsupported reset request type.');
                return res.redirect('/settings');
            }
        }

        await db.collection('resetRequests').updateOne(
            { _id: request._id, status: 'pending' },
            {
                $set: {
                    status: decision === 'approve' ? 'approved' : 'rejected',
                    decidedBy: req.session.currentuser,
                    decidedAt: new Date()
                }
            }
        );
        await writeAudit(req, `${decision === 'approve' ? 'Approved' : 'Rejected'} reset request`, request.type === 'attendance' ? `Attendance week ${request.week}` : 'Bingo board');
        req.flash('success_msg', `Reset request ${decision === 'approve' ? 'approved' : 'rejected'}.`);
        res.redirect('/settings');
    } catch (error) {
        console.error('Error deciding reset request:', error);
        req.flash('error_msg', 'Unable to process reset request.');
        res.redirect('/settings');
    }
});

// UPDATE THE STAFF ALLOWLIST FOR PRIVATE CHECK-INS.
app.post('/settings/check-in-access', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage check-in access.');
        return res.redirect('/settings');
    }

    const selectedIds = Array.isArray(req.body.accessUserIds)
        ? req.body.accessUserIds
        : (req.body.accessUserIds ? [req.body.accessUserIds] : []);
    const accessUserIds = [...new Set(selectedIds.map((id) => String(id).trim()).filter((id) => /^[0-9]{1,30}$/.test(id)))];

    try {
        await db.collection('settings').updateOne(
            { _id: 'appSettings' },
            { $set: { checkInAccessUserIds: accessUserIds } },
            { upsert: true }
        );
        await writeAudit(req, 'Updated private check-in access', `${accessUserIds.length} user${accessUserIds.length === 1 ? '' : 's'} allowed`);
        req.flash('success_msg', 'Check-in access updated.');
    } catch (error) {
        console.error('Error updating check-in access:', error);
        req.flash('error_msg', 'Unable to update check-in access.');
    }
    res.redirect('/settings');
});

// GRANT OR REMOVE DEVELOPER ACCESS WITHOUT ALTERING A USER'S ACCOUNT TYPE
app.post('/settings/developer-access', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage developer access.');
        return res.redirect('/settings');
    }

    const { discordId, isDeveloper } = req.body;
    if (!discordId) return res.redirect('/settings');

    try {
        await db.collection('users').updateOne(
            { 'login.discordId': discordId },
            { $set: { isDeveloper: isDeveloper === 'true' } }
        );
        req.flash('success_msg', 'Developer access updated.');
        res.redirect('/settings');
    } catch (error) {
        console.error('Error updating developer access:', error);
        req.flash('error_msg', 'Unable to update developer access.');
        res.redirect('/settings');
    }
});

// TOGGLE MAINTENANCE MODE AND UPDATE CUSTOM MESSAGE
app.post('/settings/maintenance', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage maintenance mode.');
        return res.redirect('/settings');
    }

    const enabled = req.body.enabled === 'true' || req.body.enabled === 'on';
    const message = (req.body.message || '').toString().trim() || 'The website is currently undergoing scheduled maintenance. Please check back soon.';

    try {
        await db.collection('settings').updateOne(
            { _id: 'appSettings' },
            {
                $set: {
                    'maintenance.enabled': enabled,
                    'maintenance.message': message,
                    'maintenance.updatedAt': new Date().toISOString().slice(0, 19),
                    'maintenance.updatedBy': req.session.currentuser
                }
            },
            { upsert: true }
        );

        await writeAudit(
            req,
            enabled ? 'Maintenance Mode Enabled' : 'Maintenance Mode Disabled',
            `Maintenance mode was turned ${enabled ? 'ON' : 'OFF'}`
        );

        broadcastDataUpdate('settings');
        req.flash('success_msg', `Maintenance mode is now ${enabled ? 'ENABLED' : 'DISABLED'}.`);
        res.redirect('/settings');
    } catch (error) {
        console.error('Error updating maintenance mode:', error);
        req.flash('error_msg', 'Unable to update maintenance mode.');
        res.redirect('/settings');
    }
});

// TOGGLE THE MANUAL HALLOWEEN SEASONAL THEME.
app.post('/settings/halloween', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage Halloween settings.');
        return res.redirect('/settings');
    }

    const enabled = req.body.enabled === 'true' || req.body.enabled === 'on';

    try {
        const halloweenSettings = {
            'halloween.enabled': enabled,
            'halloween.updatedAt': new Date().toISOString(),
            'halloween.updatedBy': req.session.currentuser
        };
        if (enabled) halloweenSettings['christmas.enabled'] = false;

        await db.collection('settings').updateOne(
            { _id: 'appSettings' },
            { $set: halloweenSettings },
            { upsert: true }
        );
        await writeAudit(req, `${enabled ? 'Enabled' : 'Disabled'} Halloween theme`, 'Manual seasonal theme setting');
        req.flash('success_msg', `Halloween theme ${enabled ? 'enabled' : 'disabled'}.`);
    } catch (error) {
        console.error('Error updating Halloween settings:', error);
        req.flash('error_msg', 'Unable to update Halloween settings.');
    }
    res.redirect('/settings#system');
});

// TOGGLE THE MANUAL CHRISTMAS SEASONAL THEME. ENABLING IT DISABLES HALLOWEEN.
app.post('/settings/christmas', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage Christmas settings.');
        return res.redirect('/settings');
    }

    const enabled = req.body.enabled === 'true' || req.body.enabled === 'on';

    try {
        const christmasSettings = {
            'christmas.enabled': enabled,
            'christmas.updatedAt': new Date().toISOString(),
            'christmas.updatedBy': req.session.currentuser
        };
        if (enabled) christmasSettings['halloween.enabled'] = false;

        await db.collection('settings').updateOne(
            { _id: 'appSettings' },
            { $set: christmasSettings },
            { upsert: true }
        );
        await writeAudit(req, `${enabled ? 'Enabled' : 'Disabled'} Christmas theme`, 'Manual seasonal theme setting');
        req.flash('success_msg', `Christmas theme ${enabled ? 'enabled' : 'disabled'}.`);
    } catch (error) {
        console.error('Error updating Christmas settings:', error);
        req.flash('error_msg', 'Unable to update Christmas settings.');
    }
    res.redirect('/settings#system');
});

// UPDATE DISCORD WEBHOOK CONFIGURATION
app.post('/settings/webhooks', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage Discord webhooks.');
        return res.redirect('/settings');
    }

    const url = (req.body.url || '').toString().trim();
    const housePointsUrl = (req.body.housePointsUrl || '').toString().trim();
    const eventsUrl = (req.body.eventsUrl || '').toString().trim();
    const pdLogsUrl = (req.body.pdLogsUrl || '').toString().trim();
    const applicationsSecret = (req.body.applicationsSecret || '').toString().trim() || 'drowsy-apps-secret';
    const notifyLoa = req.body.notifyLoa === 'true' || req.body.notifyLoa === 'on';
    const notifyStrikes = req.body.notifyStrikes === 'true' || req.body.notifyStrikes === 'on';
    const notifyFeedback = req.body.notifyFeedback === 'true' || req.body.notifyFeedback === 'on';
    const notifyApplications = req.body.notifyApplications === 'true' || req.body.notifyApplications === 'on';
    const notifyHousePoints = req.body.notifyHousePoints === 'true' || req.body.notifyHousePoints === 'on';
    const notifyEvents = req.body.notifyEvents === 'true' || req.body.notifyEvents === 'on';
    const notifyPdLogs = req.body.notifyPdLogs === 'true' || req.body.notifyPdLogs === 'on';

    const isValidWebhook = (u) => !u || u.startsWith('https://discord.com/api/webhooks/');

    if (!isValidWebhook(url) || !isValidWebhook(housePointsUrl) || !isValidWebhook(eventsUrl) || !isValidWebhook(pdLogsUrl)) {
        req.flash('error_msg', 'Discord webhook URLs must start with https://discord.com/api/webhooks/');
        return res.redirect('/settings');
    }

    try {
        await db.collection('settings').updateOne(
            { _id: 'appSettings' },
            {
                $set: {
                    'webhooks.url': url,
                    'webhooks.housePointsUrl': housePointsUrl,
                    'webhooks.eventsUrl': eventsUrl,
                    'webhooks.pdLogsUrl': pdLogsUrl,
                    'webhooks.applicationsSecret': applicationsSecret,
                    'webhooks.notifyLoa': notifyLoa,
                    'webhooks.notifyStrikes': notifyStrikes,
                    'webhooks.notifyFeedback': notifyFeedback,
                    'webhooks.notifyApplications': notifyApplications,
                    'webhooks.notifyHousePoints': notifyHousePoints,
                    'webhooks.notifyEvents': notifyEvents,
                    'webhooks.notifyPdLogs': notifyPdLogs,
                    'webhooks.updatedAt': new Date().toISOString().slice(0, 19),
                    'webhooks.updatedBy': req.session.currentuser
                }
            },
            { upsert: true }
        );

        await writeAudit(
            req,
            'Updated Discord Webhooks',
            `Channels configured: General=${Boolean(url)}, HousePoints=${Boolean(housePointsUrl)}, Events=${Boolean(eventsUrl)}, PD Logs=${Boolean(pdLogsUrl)}`
        );

        // Send connection test embeds to configured channels
        if (url) {
            postWebhookPayload(url, {
                title: '🔗 General Discord Webhook Connected',
                color: 0x5865F2,
                description: 'Drowsy Vocals management alerts are now connected to this channel.',
                fields: [
                    { name: 'LOA Alerts', value: notifyLoa ? '✅ Enabled' : '❌ Disabled', inline: true },
                    { name: 'Strike Alerts', value: notifyStrikes ? '✅ Enabled' : '❌ Disabled', inline: true },
                    { name: 'Feedback Alerts', value: notifyFeedback ? '✅ Enabled' : '❌ Disabled', inline: true },
                    { name: 'Application Alerts', value: notifyApplications ? '✅ Enabled' : '❌ Disabled', inline: true }
                ]
            });
        }

        if (housePointsUrl && housePointsUrl !== url) {
            postWebhookPayload(housePointsUrl, {
                title: '🏆 House Points Channel Webhook Connected',
                color: 0xFBBF24,
                description: 'House point awards, deductions, and standings will be broadcast to this channel.',
                fields: [
                    { name: 'House Points Alerts', value: notifyHousePoints ? '✅ Enabled' : '❌ Disabled', inline: true }
                ]
            });
        }

        if (eventsUrl && eventsUrl !== url && eventsUrl !== housePointsUrl) {
            postWebhookPayload(eventsUrl, {
                title: '📅 Events Schedule Channel Webhook Connected',
                color: 0x8B5CF6,
                description: 'Community event schedules, karaoke announcements, and stage updates will be broadcast to this channel.',
                fields: [
                    { name: 'Event Schedule Alerts', value: notifyEvents ? '✅ Enabled' : '❌ Disabled', inline: true }
                ]
            });
        }

        if (pdLogsUrl && pdLogsUrl !== url && pdLogsUrl !== housePointsUrl && pdLogsUrl !== eventsUrl) {
            postWebhookPayload(pdLogsUrl, {
                title: '🛡️ PD Logs Webhook Connected',
                color: 0x22C55E,
                description: 'Staff additions, promotions, demotions, and departures will be broadcast to this channel.',
                fields: [
                    { name: 'Staff Change Alerts', value: notifyPdLogs ? 'Enabled' : 'Disabled', inline: true }
                ]
            });
        }

        req.flash('success_msg', 'Discord webhooks & channel routing saved successfully.');
        res.redirect('/settings');
    } catch (error) {
        console.error('Error updating webhook settings:', error);
        req.flash('error_msg', 'Unable to update webhook settings.');
        res.redirect('/settings');
    }
});

// ADD SETTINGS OPTION
app.post('/settings/add-option', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage settings.');
        return res.redirect('/settings');
    }

    const { category, name, color, order, capacity, minDaysInGrade } = req.body;
    const trimmedName = (name || '').toString().trim();

    if (!SETTINGS_CATEGORIES.includes(category) || !trimmedName) {
        req.flash('error_msg', 'A category and name are required.');
        return res.redirect('/settings');
    }

    try {
        const settings = await getSettings();
        const alreadyExists = (settings[category] || [])
            .some((item) => item.name.toLowerCase() === trimmedName.toLowerCase());

        if (alreadyExists) {
            req.flash('error_msg', 'That option already exists.');
            return res.redirect('/settings');
        }

        const option = { name: trimmedName };
        if (category === 'ranks') {
            const parsedOrder = Number(order);
            option.order = Number.isFinite(parsedOrder) ? parsedOrder : settings.ranks.length;
            option.capacity = parseCapacity(capacity);
            option.minDaysInGrade = parsePositiveInt(minDaysInGrade);
        } else {
            option.color = color || '#242320';
        }

        await db.collection('settings').updateOne(
            { _id: 'appSettings' },
            { $push: { [category]: option } },
            { upsert: true }
        );

        req.flash('success_msg', 'Option added.');
        res.redirect('/settings');
    } catch (error) {
        console.error('Error adding settings option:', error);
        res.redirect('/settings');
    }
});

// UPDATE SETTINGS OPTION
app.post('/settings/update-option', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage settings.');
        return res.redirect('/settings');
    }

    const { category, originalName, name, color, order, capacity, minDaysInGrade } = req.body;
    const trimmedName = (name || '').toString().trim();

    if (!SETTINGS_CATEGORIES.includes(category) || !originalName || !trimmedName) {
        return res.redirect('/settings');
    }

    try {
        const updateFields = {
            [`${category}.$[item].name`]: trimmedName
        };

        if (category === 'ranks') {
            const parsedOrder = Number(order);
            updateFields[`${category}.$[item].order`] = Number.isFinite(parsedOrder) ? parsedOrder : 0;
            updateFields[`${category}.$[item].capacity`] = parseCapacity(capacity);
            updateFields[`${category}.$[item].minDaysInGrade`] = parsePositiveInt(minDaysInGrade);
        } else {
            updateFields[`${category}.$[item].color`] = color || '#242320';
        }

        await db.collection('settings').updateOne(
            { _id: 'appSettings' },
            { $set: updateFields },
            { arrayFilters: [{ 'item.name': originalName }] }
        );

        let renamedUsers = 0;
        if (category === 'ranks' && originalName !== trimmedName) {
            const result = await db.collection('users').updateMany(
                { accountType: originalName },
                { $set: { accountType: trimmedName } }
            );
            renamedUsers = result.modifiedCount;

            if (req.session.accountType === originalName) {
                req.session.accountType = trimmedName;
            }

            await writeAudit(req, 'Renamed rank', `${originalName} → ${trimmedName} (${renamedUsers} account${renamedUsers === 1 ? '' : 's'} updated)`);
        }

        req.flash('success_msg', category === 'ranks' && originalName !== trimmedName
            ? `Rank updated and applied to ${renamedUsers} account${renamedUsers === 1 ? '' : 's'}.`
            : 'Option updated.');
        res.redirect('/settings');
    } catch (error) {
        console.error('Error updating settings option:', error);
        res.redirect('/settings');
    }
});

// UPDATE INACTIVITY & PROMOTION ALERT SETTINGS
app.post('/settings/alerts', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage alert settings.');
        return res.redirect('/settings');
    }

    const inactivityDays = parsePositiveInt(req.body.inactivityDaysThreshold) ?? 14;
    const inactivityAttendance = parsePositiveInt(req.body.inactivityAttendanceThreshold) ?? 2;

    try {
        await db.collection('settings').updateOne(
            { _id: 'appSettings' },
            {
                $set: {
                    'alerts.inactivityDaysThreshold': inactivityDays,
                    'alerts.inactivityAttendanceThreshold': inactivityAttendance,
                    'alerts.updatedAt': new Date().toISOString().slice(0, 19),
                    'alerts.updatedBy': req.session.currentuser
                }
            },
            { upsert: true }
        );

        await writeAudit(
            req,
            'Updated Alert Thresholds',
            `Inactivity days: ${inactivityDays}, Missed meetings: ${inactivityAttendance}`
        );

        broadcastDataUpdate('settings');
        req.flash('success_msg', 'Alert thresholds updated.');
        res.redirect('/settings');
    } catch (error) {
        console.error('Error updating alert settings:', error);
        req.flash('error_msg', 'Unable to update alert settings.');
        res.redirect('/settings');
    }
});

// DELETE SETTINGS OPTION
app.post('/settings/delete-option', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage settings.');
        return res.redirect('/settings');
    }

    const { category, name } = req.body;

    if (!SETTINGS_CATEGORIES.includes(category) || !name) {
        return res.redirect('/settings');
    }

    try {
        await db.collection('settings').updateOne(
            { _id: 'appSettings' },
            { $pull: { [category]: { name } } }
        );

        req.flash('success_msg', 'Option removed.');
        res.redirect('/settings');
    } catch (error) {
        console.error('Error deleting settings option:', error);
        res.redirect('/settings');
    }
});

// DELETE USER (MANAGEMENT / GOD ACCESS ONLY)
app.post('/deleteUser', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to delete users.');
        return res.redirect('/roster');
    }

    const { discordId } = req.body;
    const cleanDiscordId = (discordId || '').toString().trim();

    if (!cleanDiscordId) {
        req.flash('error_msg', 'Invalid Discord ID.');
        return res.redirect('/roster');
    }

    if (cleanDiscordId === req.session.currentuser) {
        req.flash('error_msg', 'You cannot delete your own account while logged in.');
        return res.redirect('/roster');
    }

    try {
        const targetUser = await db.collection('users').findOne({ 'login.discordId': cleanDiscordId });
        if (!targetUser) {
            req.flash('error_msg', 'User not found.');
            return res.redirect('/roster');
        }

        // Only Gods / Developers can delete other God accounts
        if ((GOD_ROLES.includes(targetUser.accountType) || targetUser.isDeveloper) && !hasGodAccess(req)) {
            req.flash('error_msg', 'Only Realm Gods, Mr. Sandman, or Developers can delete God-level accounts.');
            return res.redirect('/roster');
        }

        await archiveDeletedUserStrikes(targetUser, req.session.currentuser);
        await db.collection('users').deleteOne({ 'login.discordId': cleanDiscordId });
        await writeAudit(req, 'Deleted User', `${targetUser.displayName || targetUser.discordUser || cleanDiscordId} (${cleanDiscordId})`);
        sendPdLogsWebhook('# 👋 Staff Departure 👋', 0xEF4444, [
            { name: 'Staff Member', value: `${targetUser.displayName || targetUser.discordUser || cleanDiscordId} (<@${cleanDiscordId}>)`, inline: true },
            { name: 'Final Rank', value: targetUser.accountType || 'Unassigned', inline: true },
            { name: 'Removed By', value: `<@${req.session.currentuser}>`, inline: true }
        ]);

        req.flash('success_msg', `Deleted user ${targetUser.displayName || cleanDiscordId}.`);
        res.redirect('/roster');
    } catch (error) {
        console.error('Error during user deletion:', error);
        req.flash('error_msg', 'Unable to delete user.');
        res.redirect('/roster');
    }
});

// ==========================================================================
// DROWSY DISCORD BOT MANAGEMENT PORTAL (GODS & DEVELOPERS ONLY)
// ==========================================================================

// RECEIVE COMPLETED DISCORD VOICE SESSIONS FROM DROWSYBOT
app.post('/api/internal/voice-sessions', requireDatabase, async (req, res) => {
    const authorization = String(req.get('authorization') || '');
    const bearerToken = authorization.startsWith('Bearer ') ? authorization.slice(7).trim() : '';
    const presentedSecret = String(req.get('x-bot-api-key') || bearerToken);
    if (!voiceActivityApiSecret || !safeTimingCompare(presentedSecret, voiceActivityApiSecret)) {
        return res.status(401).json({ error: 'Unauthorized.' });
    }

    const incomingSessions = req.body?.sessions;
    if (!Array.isArray(incomingSessions) || incomingSessions.length > 500) {
        return res.status(400).json({ error: 'sessions must be an array containing no more than 500 items.' });
    }

    const activitySettings = await getSettings();
    const discordIdPattern = /^\d{17,20}$/;
    const safeName = (value, fallback) => {
        const name = String(value || '').trim();
        return name && name.length <= 200 ? name : fallback;
    };
    const documents = [];

    for (let index = 0; index < incomingSessions.length; index += 1) {
        const session = incomingSessions[index] || {};
        const sessionId = String(session.sessionId || '').trim();
        const guildId = String(session.guildId || '').trim();
        const userId = String(session.userId || '').trim();
        const channelId = String(session.channelId || '').trim();
        const startedMs = Date.parse(session.startedAt);
        const endedMs = Date.parse(session.endedAt);
        const durationSeconds = Math.round((endedMs - startedMs) / 1000);

        if (
            !/^[A-Za-z0-9_-]{1,100}$/.test(sessionId)
            || !discordIdPattern.test(guildId)
            || !discordIdPattern.test(userId)
            || !discordIdPattern.test(channelId)
            || !Number.isFinite(startedMs)
            || !Number.isFinite(endedMs)
            || durationSeconds < 60
            || durationSeconds > 7 * 24 * 60 * 60
        ) {
            return res.status(400).json({ error: `Invalid voice session at index ${index}.` });
        }

        documents.push({
            sessionId,
            guildId,
            guildName: safeName(session.guildName, guildId),
            userId,
            userName: safeName(session.userName, userId),
            channelId,
            channelName: safeName(session.channelName, channelId),
            startedAt: new Date(startedMs).toISOString(),
            endedAt: new Date(endedMs).toISOString(),
            durationSeconds,
            eligibleForActivity: isVoiceActivityChannelAllowed(activitySettings, channelId),
            receivedAt: new Date()
        });
    }

    const uniqueDocuments = [...new Map(documents.map((document) => [document.sessionId, document])).values()];
    try {
        const result = uniqueDocuments.length
            ? await db.collection('voiceActivitySessions').bulkWrite(
                uniqueDocuments.map((document) => ({
                    updateOne: {
                        filter: { sessionId: document.sessionId },
                        update: { $setOnInsert: { ...document, housePointsAwarded: false } },
                        upsert: true
                    }
                })),
                { ordered: false }
            )
            : { upsertedCount: 0 };
        const activityReceivedAt = new Date().toISOString();
        await db.collection('settings').updateOne(
            { _id: 'appSettings' },
            {
                $set: {
                    voiceActivityLastReceivedAt: activityReceivedAt,
                    voiceActivityLastBatchSize: uniqueDocuments.length
                }
            },
            { upsert: true }
        );

        const sessionsToAward = uniqueDocuments.length
            ? await db.collection('voiceActivitySessions')
                .find({
                    sessionId: { $in: uniqueDocuments.map((document) => document.sessionId) },
                    housePointsAwarded: { $ne: true }
                })
                .toArray()
            : [];
        let pointsAwarded = 0;
        for (const session of sessionsToAward) {
            const claimResult = await db.collection('voiceActivitySessions').updateOne(
                {
                    sessionId: session.sessionId,
                    housePointsAwarded: { $ne: true },
                    housePointsAwardProcessing: { $ne: true }
                },
                { $set: { housePointsAwardProcessing: true } }
            );
            if (!claimResult.modifiedCount) continue;

            try {
                const eligibleForActivity = typeof session.eligibleForActivity === 'boolean'
                    ? session.eligibleForActivity
                    : isVoiceActivityChannelAllowed(activitySettings, session.channelId);
                if (!eligibleForActivity) {
                    await db.collection('voiceActivitySessions').updateOne(
                        { sessionId: session.sessionId, housePointsAwardProcessing: true },
                        {
                            $set: {
                                housePointsAwarded: true,
                                housePointsAwardedAt: new Date().toISOString()
                            },
                            $unset: { housePointsAwardProcessing: '' }
                        }
                    );
                    continue;
                }

                if (await awardAutomaticVoicePoints(session)) pointsAwarded += 1;
                await db.collection('voiceActivitySessions').updateOne(
                    { sessionId: session.sessionId, housePointsAwardProcessing: true },
                    {
                        $set: {
                            housePointsAwarded: true,
                            housePointsAwardedAt: new Date().toISOString()
                        },
                        $unset: { housePointsAwardProcessing: '' }
                    }
                );
            } catch (error) {
                console.error(`Automatic voice house-point award failed for session ${session.sessionId}:`, error);
                await db.collection('voiceActivitySessions').updateOne(
                    { sessionId: session.sessionId, housePointsAwardProcessing: true },
                    { $unset: { housePointsAwardProcessing: '' } }
                );
            }
        }
        if (pointsAwarded) broadcastDataUpdate('users');

        return res.status(202).json({
            accepted: uniqueDocuments.length,
            inserted: result.upsertedCount || 0,
            pointsAwarded
        });
    } catch (error) {
        console.error('Voice activity ingestion failed:', error);
        return res.status(500).json({ error: 'Unable to record voice activity.' });
    }
});

// STAFF VOICE ACTIVITY DASHBOARD
app.post('/staff-activity/channels', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage voice activity channels.');
        return res.redirect('/staff-activity');
    }

    const mode = String(req.body.voiceActivityChannelMode || '');
    if (!['all', 'selected'].includes(mode)) {
        req.flash('error_msg', 'Choose whether all channels or selected channels count for activity.');
        return res.redirect('/staff-activity#voice-channels');
    }

    const submittedIds = [
        req.body.voiceActivityChannelIds,
        req.body.additionalVoiceActivityChannelIds
    ].flatMap((value) => Array.isArray(value) ? value : (value ? [value] : []))
        .flatMap((value) => String(value).split(/[,\s]+/))
        .map((value) => value.trim())
        .filter(Boolean);
    if (submittedIds.some((id) => !/^\d{17,20}$/.test(id))) {
        req.flash('error_msg', 'Voice channel IDs must contain 17 to 20 digits.');
        return res.redirect('/staff-activity#voice-channels');
    }

    const channelIds = [...new Set(submittedIds)];
    if (channelIds.length > 500) {
        req.flash('error_msg', 'Select no more than 500 voice channels.');
        return res.redirect('/staff-activity#voice-channels');
    }
    if (mode === 'selected' && !channelIds.length) {
        req.flash('error_msg', 'Select at least one channel, or choose all channels.');
        return res.redirect('/staff-activity#voice-channels');
    }

    try {
        await db.collection('settings').updateOne(
            { _id: 'appSettings' },
            {
                $set: {
                    voiceActivityChannelMode: mode,
                    voiceActivityChannelIds: mode === 'selected' ? channelIds : [],
                    voiceActivityChannelsUpdatedAt: new Date().toISOString(),
                    voiceActivityChannelsUpdatedBy: req.session.currentuser
                }
            },
            { upsert: true }
        );
        await writeAudit(
            req,
            'Updated voice activity channel eligibility',
            mode === 'all' ? 'All voice channels count.' : `${channelIds.length} voice channel(s) selected.`
        );
        req.flash('success_msg', 'Voice activity channel settings updated.');
    } catch (error) {
        console.error('Error updating voice activity channel settings:', error);
        req.flash('error_msg', 'Unable to update voice activity channel settings.');
    }
    res.redirect('/staff-activity#voice-channels');
});

app.get('/staff-activity', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');
    if (!hasManagementAccess(req)) return res.status(403).send('You do not have permission to view staff activity.');

    try {
        const activitySettings = await getSettings();
        const requestedRange = Number.parseInt(req.query.range, 10);
        const rangeDays = [7, 14, 30, 90].includes(requestedRange) ? requestedRange : 14;
        const now = new Date();
        const activityWindow = getStaffActivityWindow(now, rangeDays, STAFF_ACTIVITY_TIME_ZONE);
        const rangeStartMs = activityWindow.startMs;
        const rangeEndMs = activityWindow.endMs;
        const rangeStartIso = new Date(rangeStartMs).toISOString();
        const rangeEndIso = new Date(rangeEndMs).toISOString();
        const staffRankNames = (activitySettings.ranks || []).map((rank) => rank.name).filter(Boolean);
        const users = staffRankNames.length
            ? await db.collection('users').find(
                {
                    'login.discordId': { $exists: true },
                    accountType: { $in: staffRankNames }
                },
                { projection: { displayName: 1, discordUser: 1, avatarUrl: 1, accountType: 1, 'login.discordId': 1 } }
            ).toArray()
            : [];
        const userById = new Map(
            users
                .filter((user) => user.login?.discordId)
                .map((user) => [String(user.login.discordId), {
                    displayName: user.displayName || user.discordUser || user.login.discordId,
                    avatarUrl: user.avatarUrl || null
                }])
        );
        const staffIds = [...userById.keys()];
        const match = {
            userId: { $in: staffIds },
            $and: [
                { $or: [{ startedAt: { $lt: rangeEndIso } }, { startedAt: { $lt: new Date(rangeEndMs) } }] },
                { $or: [{ endedAt: { $gte: rangeStartIso } }, { endedAt: { $gte: new Date(rangeStartMs) } }] }
            ]
        };
        const sessionsCollection = db.collection('voiceActivitySessions');
        const [activitySessions, botLiveState, mostRecentlyReceivedSession] = await Promise.all([
            staffIds.length
                ? sessionsCollection.find(match).toArray()
                : [],
            getBotLiveState(),
            sessionsCollection.find({}, { projection: { receivedAt: 1 } })
                .sort({ receivedAt: -1 })
                .limit(1)
                .next()
        ]);
        const countedActivitySessions = activitySessions.filter((session) => session.eligibleForActivity !== false);
        const lastActivityReceivedAt = activitySettings.voiceActivityLastReceivedAt
            || mostRecentlyReceivedSession?.receivedAt
            || null;
        const lastActivityBatchSize = Number.isFinite(Number(activitySettings.voiceActivityLastBatchSize))
            ? Number(activitySettings.voiceActivityLastBatchSize)
            : null;

        const toHours = (seconds) => Number((Number(seconds || 0) / 3600).toFixed(2));
        const dailyTotals = new Map();
        for (let dayOffset = 0; dayOffset < rangeDays; dayOffset += 1) {
            const date = shiftDateKey(activityWindow.startDate, dayOffset);
            dailyTotals.set(date, { date, seconds: 0, sessions: 0 });
        }
        const staffTotals = new Map();
        const channelTotals = new Map();
        const addActivity = (session, activityRange) => {
            const staffTotal = staffTotals.get(session.userId) || {
                userId: session.userId,
                displayName: userById.get(session.userId)?.displayName || session.userName || session.userId,
                avatarUrl: userById.get(session.userId)?.avatarUrl || null,
                seconds: 0,
                sessions: 0
            };
            staffTotal.seconds += activityRange.seconds;
            staffTotal.sessions += 1;
            staffTotals.set(session.userId, staffTotal);

            const liveChannelKey = `${session.guildId}:${session.channelId}`;
            const channelTotal = channelTotals.get(liveChannelKey) || {
                guildId: session.guildId,
                guildName: session.guildName || session.guildId,
                channelId: session.channelId,
                channelName: session.channelName || session.channelId,
                seconds: 0,
                sessions: 0
            };
            channelTotal.seconds += activityRange.seconds;
            channelTotal.sessions += 1;
            channelTotals.set(liveChannelKey, channelTotal);

            splitActivityAcrossDays(activityRange.startMs, activityRange.endMs, STAFF_ACTIVITY_TIME_ZONE)
                .forEach((daySegment) => {
                const dailyTotal = dailyTotals.get(daySegment.date);
                if (dailyTotal) {
                    dailyTotal.seconds += daySegment.seconds;
                    dailyTotal.sessions += 1;
                }
            });
        };
        countedActivitySessions.forEach((session) => {
            const activityRange = clipActivitySession(session.startedAt, session.endedAt, rangeStartMs, rangeEndMs);
            if (activityRange) addActivity(session, activityRange);
        });
        const afkChannelByGuild = new Map(
            (botLiveState.guilds || []).map((guild) => [guild.id, guild.afkChannelId])
        );
        const liveSessions = (botLiveState.discordMembers || [])
            .filter((member) => (
                member.voiceChannelId
                && userById.has(member.userId)
                && member.voiceChannelId !== afkChannelByGuild.get(member.guildId)
                && isVoiceActivityChannelAllowed(activitySettings, member.voiceChannelId)
            ))
            .map((member) => {
                const startedMs = Date.parse(member.voiceJoinedAt || '');
                return {
                    guildId: member.guildId,
                    guildName: (botLiveState.guilds || []).find((guild) => guild.id === member.guildId)?.name || member.guildId,
                    userId: member.userId,
                    userName: userById.get(member.userId).displayName,
                    channelId: member.voiceChannelId,
                    channelName: member.voiceChannelName || member.voiceChannelId,
                    startedAt: Number.isFinite(startedMs) ? new Date(startedMs).toISOString() : null,
                    durationSeconds: Number.isFinite(startedMs) ? Math.max(0, (Date.now() - startedMs) / 1000) : 0
                };
            });
        const voiceActivityChannelMode = activitySettings.voiceActivityChannelMode === 'selected' ? 'selected' : 'all';
        const voiceActivityChannelIds = Array.isArray(activitySettings.voiceActivityChannelIds)
            ? activitySettings.voiceActivityChannelIds.filter((channelId) => /^\d{17,20}$/.test(String(channelId)))
            : [];
        const guildById = new Map((botLiveState.guilds || []).map((guild) => [guild.id, guild]));
        const channelOptionsById = new Map();
        const addChannelOption = (guildId, guildName, channelId, channelName) => {
            const cleanChannelId = String(channelId || '').trim();
            if (!/^\d{17,20}$/.test(cleanChannelId) || channelOptionsById.has(cleanChannelId)) return;
            channelOptionsById.set(cleanChannelId, {
                channelId: cleanChannelId,
                guildName: guildName || guildId || 'Discord',
                channelName: channelName || cleanChannelId
            });
        };
        (botLiveState.guilds || []).forEach((guild) => {
            const reportedChannels = [
                ...(Array.isArray(guild.channels) ? guild.channels : []),
                ...(Array.isArray(guild.voiceChannels) ? guild.voiceChannels : [])
            ];
            reportedChannels.forEach((channel) => {
                addChannelOption(guild.id, guild.name, channel.id, channel.name);
            });
        });
        activitySessions.forEach((session) => {
            addChannelOption(session.guildId, session.guildName, session.channelId, session.channelName);
        });
        (botLiveState.discordMembers || []).forEach((member) => {
            if (!member.voiceChannelId || member.voiceChannelId === afkChannelByGuild.get(member.guildId)) return;
            const guild = guildById.get(member.guildId);
            addChannelOption(
                member.guildId,
                guild?.name || member.guildId,
                member.voiceChannelId,
                member.voiceChannelName
            );
        });
        voiceActivityChannelIds.forEach((channelId) => {
            addChannelOption(null, 'Configured channel', channelId, channelId);
        });
        const voiceActivityChannelOptions = [...channelOptionsById.values()]
            .sort((a, b) => `${a.guildName} ${a.channelName}`.localeCompare(`${b.guildName} ${b.channelName}`));
        const staff = [...staffTotals.values()]
            .sort((a, b) => b.seconds - a.seconds)
            .map((item) => ({ ...item, hours: toHours(item.seconds) }));
        const channels = [...channelTotals.values()]
            .sort((a, b) => b.seconds - a.seconds)
            .map((item) => ({ ...item, hours: toHours(item.seconds) }));
        const daily = [...dailyTotals.values()]
            .sort((a, b) => a.date.localeCompare(b.date))
            .map((item) => ({ ...item, hours: toHours(item.seconds) }));
        const recent = countedActivitySessions
            .slice()
            .sort((a, b) => Date.parse(b.endedAt) - Date.parse(a.endedAt))
            .slice(0, 100)
            .map((session) => {
                const activityRange = clipActivitySession(session.startedAt, session.endedAt, rangeStartMs, rangeEndMs);
                return {
                    ...session,
                    displayName: userById.get(session.userId)?.displayName || session.userName || session.userId,
                    durationMinutes: Math.round((activityRange?.seconds || 0) / 60),
                    startedAt: new Date(session.startedAt).toLocaleString('en-US', { timeZone: STAFF_ACTIVITY_TIME_ZONE }),
                    endedAt: new Date(session.endedAt).toLocaleString('en-US', { timeZone: STAFF_ACTIVITY_TIME_ZONE })
                };
            });
        const live = liveSessions.map((session) => ({
            displayName: session.userName,
            channelName: session.channelName,
            joinedAt: session.startedAt
                ? new Date(session.startedAt).toLocaleString('en-US', { timeZone: STAFF_ACTIVITY_TIME_ZONE })
                : null,
            durationMinutes: Math.floor(Number(session.durationSeconds || 0) / 60)
        }));
        const totalSeconds = staff.reduce((sum, item) => sum + item.seconds, 0);
        const totalSessions = countedActivitySessions.length;
        const activeDays = daily.filter((item) => item.seconds > 0).length;
        const peakDay = daily.reduce(
            (peak, item) => item.seconds > peak.seconds ? item : peak,
            { date: null, seconds: 0, hours: 0 }
        );

        res.render('pages/staff-activity', {
            page: 'staff-activity',
            rangeDays,
            summary: {
                hours: toHours(totalSeconds),
                sessions: totalSessions,
                staffCount: staff.length,
                channelCount: channels.length,
                activeDays,
                averageDailyHours: toHours(totalSeconds / rangeDays),
                peakDay: peakDay.date,
                peakHours: toHours(peakDay.seconds)
            },
            staff,
            channels,
            daily,
            recent,
            live,
            canManageActivityChannels: hasManagementAccess(req),
            voiceActivityChannelMode,
            voiceActivityChannelIds,
            voiceActivityChannelOptions,
            botOnline: Boolean(botLiveState.online),
            trackingConfigured: Boolean(voiceActivityApiSecret),
            botConnectionError: botLiveState.connectionError || null,
            lastActivityReceivedAt,
            lastActivityBatchSize,
            activityTimeZone: STAFF_ACTIVITY_TIME_ZONE
        });
    } catch (error) {
        console.error('Error loading staff activity:', error);
        res.status(500).send('Unable to load staff activity.');
    }
});

// SERVER-WIDE ACTIVITY ANALYTICS
app.get('/analytics', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');
    if (!hasManagementAccess(req)) return res.status(403).send('You do not have permission to view server analytics.');

    const requestedRange = Number.parseInt(req.query.range, 10);
    const rangeDays = [7, 14, 30, 90].includes(requestedRange) ? requestedRange : 14;
    const emptyTotals = {
        messages: 0,
        reactions: 0,
        voiceMinutes: 0,
        joins: 0,
        leaves: 0,
        requests: 0,
        participations: 0,
        presenceUpdates: 0,
        activeMembers: 0,
        voiceVisitors: 0
    };
    let analytics = {
        guildCount: 0,
        memberCount: 0,
        daily: [],
        totals: { ...emptyTotals },
        topGames: [],
        peakActiveMembers: 0
    };
    let analyticsError = null;
    let botLiveState = { online: false, connectionError: null };

    try {
        const [result, liveState] = await Promise.all([
            botService.getAnalytics({ days: rangeDays }),
            getBotLiveState()
        ]);
        botLiveState = liveState;
        const dailyByDate = new Map();
        const games = new Map();

        (result.guilds || []).forEach((guild) => {
            analytics.guildCount += 1;
            analytics.memberCount += Number(guild.memberCount || 0);
            (guild.daily || []).forEach((item) => {
                const daily = dailyByDate.get(item.date) || {
                    date: item.date,
                    messages: 0,
                    reactions: 0,
                    voiceMinutes: 0,
                    joins: 0,
                    leaves: 0,
                    requests: 0,
                    participations: 0,
                    presenceUpdates: 0,
                    activeMembers: 0,
                    voiceVisitors: 0
                };
                Object.keys(daily).forEach((key) => {
                    if (key !== 'date') daily[key] += Number(item[key] || 0);
                });
                dailyByDate.set(item.date, daily);
                Object.entries(item.games || {}).forEach(([name, count]) => {
                    games.set(name, (games.get(name) || 0) + Number(count || 0));
                });
            });
        });

        analytics.daily = [...dailyByDate.values()].sort((a, b) => a.date.localeCompare(b.date));
        analytics.daily.forEach((item) => {
            Object.keys(emptyTotals).forEach((key) => {
                analytics.totals[key] += Number(item[key] || 0);
            });
            analytics.peakActiveMembers = Math.max(analytics.peakActiveMembers, item.activeMembers);
        });
        analytics.topGames = [...games.entries()]
            .map(([name, count]) => ({ name, count }))
            .sort((a, b) => b.count - a.count)
            .slice(0, 10);
    } catch (error) {
        analyticsError = error.message || 'Analytics data is unavailable.';
        console.error('Error loading server analytics:', error);
        try {
            botLiveState = await getBotLiveState();
        } catch (liveStateError) {
            console.error('Error loading bot status for server analytics:', liveStateError);
        }
    }

    res.render('pages/analytics', {
        page: 'analytics',
        rangeDays,
        analytics,
        analyticsError,
        botOnline: Boolean(botLiveState.online),
        botConnectionError: botLiveState.connectionError || null
    });
});

// BOT MAIN DASHBOARD
app.get('/bot', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasGodAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage the Discord bot.');
        return res.redirect('/dashboard');
    }

    try {
        const [botLiveState, settings, allUsers] = await Promise.all([
            getBotLiveState(),
            getSettings(),
            db.collection('users').find({}, { projection: { displayName: 1, discordUser: 1, accountType: 1, house: 1, avatarUrl: 1, 'login.discordId': 1 } }).toArray()
        ]);
        const {
            templates: bingoTemplates,
            activeTemplateId: activeBingoTemplateId,
            activeTemplate: activeBingoTemplate
        } = getBingoTemplateConfig(settings);

        const botEnv = parseBotEnv(BOT_ENV_FILE);
        const nowSinging = readBotJson(path.join(BOT_ASSETS_DIR, 'obs-now-singing.json'), {
            text: 'Show Offline',
            avatarUrl: null
        });
        const obsAds = readBotJson(path.join(BOT_DATA_DIR, 'obs-ads.json'), {
            items: [],
            activeId: null,
            rotationIntervalMs: null
        });
        const storedAllowedInviteIds = readBotJson(path.join(BOT_DATA_DIR, 'allowed-invite-users.json'), []);
        const rawAllowedInviteData = getAllowedInviteData(botLiveState, storedAllowedInviteIds);
        const inviteItems = Array.isArray(rawAllowedInviteData)
            ? rawAllowedInviteData
            : (rawAllowedInviteData?.users || []);
        const usersByDiscordId = new Map(
            allUsers
                .filter(u => u.login?.discordId)
                .map(u => [String(u.login.discordId).trim(), u])
        );
        const allowedInvites = inviteItems.map((item) => {
            const isObj = typeof item === 'object' && item !== null;
            const userId = String(isObj ? (item.userId || item.id || '') : item).trim();
            const user = usersByDiscordId.get(userId);

            let displayName = user?.displayName || user?.discordUser;
            if (!displayName && isObj && item.displayName && item.displayName !== userId) {
                displayName = item.displayName;
            }
            if (!displayName) {
                displayName = userId ? `Discord User (${userId})` : 'Unknown Discord user';
            }

            const avatarUrl = user?.avatarUrl || (isObj ? item.avatarUrl : null) || null;

            return {
                userId,
                displayName,
                avatarUrl
            };
        }).filter(item => Boolean(item.userId));
        const guildConfigs = readBotJson(path.join(BOT_DATA_DIR, 'guild-config.json'), {});
        const configuredGuildId = String(botEnv.DISCORD_GUILD_ID || '').trim();
        const botGuilds = Array.isArray(botLiveState.guilds) ? botLiveState.guilds : [];
        const portalBotLiveState = {
            ...botLiveState,
            guilds: configuredGuildId
                ? botGuilds.filter(guild => String(guild.id) === configuredGuildId)
                : botGuilds
        };

        res.render('pages/bot', {
            page: 'bot',
            botLiveState: portalBotLiveState,
            botEnv,
            nowSinging,
            obsAds,
            allowedInvites,
            guildConfigs,
            users: allUsers.sort((a, b) => (a.displayName || a.discordUser || '').localeCompare(b.displayName || b.discordUser || '')),
            settings,
            bingoTemplates,
            activeBingoTemplateId,
            activeBingoTemplate,
            passwordResetDmPath,
            passwordResetDmFallbackPaths: getPasswordResetDmPaths()
        });
    } catch (error) {
        console.error('Error loading bot management portal:', error);
        res.status(500).send('Error loading bot management portal.');
    }
});

// DISCORD CHANNEL CONTENT VIEWER (ONE FIXED DISCORD ACCOUNT ONLY)
app.get('/discord-channels', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');
    if (!hasDiscordChannelViewerAccess(req)) return res.status(403).send('You do not have permission to view Discord channels.');

    try {
        const botLiveState = await getBotLiveState();
        const guilds = (botLiveState.guilds || []).map((guild) => ({
            id: guild.id,
            name: guild.name,
            textChannels: (guild.textChannels || []).map((channel) => ({ id: channel.id, name: channel.name }))
        }));
        res.render('pages/discord-channels', { page: 'discord-channels', guilds });
    } catch (error) {
        console.error('Error loading Discord channels:', error);
        res.status(500).send('Unable to load Discord channels.');
    }
});

app.get('/api/discord-channels/:guildId/:channelId/messages', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasDiscordChannelViewerAccess(req)) {
        return res.status(403).json({ error: 'You do not have permission to view Discord channels.' });
    }

    const guildId = String(req.params.guildId || '').trim();
    const channelId = String(req.params.channelId || '').trim();
    const limit = Math.min(Math.max(Number(req.query.limit) || 50, 1), 100);
    if (!/^\d{17,20}$/.test(guildId) || !/^\d{17,20}$/.test(channelId)) {
        return res.status(400).json({ error: 'Invalid Discord channel.' });
    }

    try {
        const result = await botService.getChannelMessages({ guildId, channelId, limit });
        res.json({ messages: Array.isArray(result?.messages) ? result.messages : [] });
    } catch (error) {
        console.error('Discord channel history request failed:', error.message);
        res.status(error.status === 503 ? 503 : 502).json({ error: error.message || 'Discord channel history is unavailable.' });
    }
});

// UPDATE SHY STAGE SETTINGS
app.post('/bot/shy-stages', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'Unauthorized.');
        return res.redirect('/dashboard');
    }

    const {
        baseName,
        alwaysVisibleCount,
        userLimit,
        unusedDeleteMinutes,
        emptyDeleteMinutes,
        cleanupIntervalSeconds,
        limitChoices,
        postEventStatsChannelId,
        maxQueueLength
    } = req.body;

    const result = await sendBotApiPost('/admin/api/settings', {
        shyStageBaseName: (baseName || '').toString().trim(),
        shyStageAlwaysVisibleCount: alwaysVisibleCount,
        shyStageUserLimit: userLimit,
        shyStageUnusedDeleteMinutes: unusedDeleteMinutes,
        shyStageEmptyDeleteMinutes: emptyDeleteMinutes,
        shyStageCleanupIntervalSeconds: cleanupIntervalSeconds,
        shyStageLimitChoices: (limitChoices || '').toString().trim(),
        postEventStatsChannelId: (postEventStatsChannelId || '').toString().trim(),
        maxQueueLength
    });

    if (result?.ok) {
        await writeAudit(req, 'Updated Bot Vocal Stage Settings', `Base: ${baseName}, Stats Channel: ${postEventStatsChannelId || 'disabled'}`);
        req.flash('success_msg', 'Vocal stage and post-event statistics settings updated live.');
    } else {
        req.flash('error_msg', 'The bot rejected these settings or is not reachable.');
    }
    res.redirect('/bot#shystages');
});

// UPDATE OBS NOW SINGING OVERLAY
app.post('/bot/now-singing', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'Unauthorized.');
        return res.redirect('/dashboard');
    }

    const text = (req.body.text || '').toString().trim() || 'Show Offline';
    const avatarUrl = (req.body.avatarUrl || '').toString().trim() || null;

    try {
        fs.writeFileSync(path.join(BOT_ASSETS_DIR, 'obs-now-singing.txt'), text + '\n', 'utf8');
        writeBotJson(path.join(BOT_ASSETS_DIR, 'obs-now-singing.json'), { text, avatarUrl });
        await writeAudit(req, 'Updated OBS Now Singing Overlay', text);
        req.flash('success_msg', 'OBS Now Singing overlay updated.');
    } catch (e) {
        console.error('Error saving now singing data:', e);
        req.flash('error_msg', 'Failed to update OBS Now Singing overlay.');
    }
    res.redirect('/bot#obs');
});

// UPLOAD OBS ADVERTISEMENT IMAGE
app.post('/bot/ads/upload', requireDatabase, (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'Unauthorized.');
        return res.redirect('/dashboard');
    }

    botAdUpload.single('image')(req, res, async (uploadError) => {
        if (uploadError) {
            req.flash('error_msg', uploadError.message || 'Unable to upload image.');
            return res.redirect('/bot#ads');
        }

        if (!req.file) {
            req.flash('error_msg', 'Please select an image file to upload.');
            return res.redirect('/bot#ads');
        }

        try {
            const title = (req.body.title || req.file.originalname).toString().trim();
            const adsData = readBotJson(path.join(BOT_DATA_DIR, 'obs-ads.json'), { items: [], activeId: null });
            const newId = crypto.randomUUID();

            const newAd = {
                id: newId,
                title,
                fileName: req.file.filename,
                contentType: req.file.mimetype,
                uploadedAt: new Date().toISOString().slice(0, 19)
            };

            adsData.items = Array.isArray(adsData.items) ? adsData.items : [];
            adsData.items.push(newAd);
            if (!adsData.activeId) adsData.activeId = newId;

            writeBotJson(path.join(BOT_DATA_DIR, 'obs-ads.json'), adsData);
            await writeAudit(req, 'Uploaded OBS Advertisement', title);
            req.flash('success_msg', `Uploaded ad: ${title}`);
        } catch (e) {
            console.error('Error uploading ad:', e);
            req.flash('error_msg', 'Failed to register advertisement.');
        }

        res.redirect('/bot#ads');
    });
});

// SET ACTIVE OBS ADVERTISEMENT
app.post('/bot/ads/select', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'Unauthorized.');
        return res.redirect('/dashboard');
    }

    const { id } = req.body;
    if (!id) return res.redirect('/bot#ads');

    try {
        const adsData = readBotJson(path.join(BOT_DATA_DIR, 'obs-ads.json'), { items: [], activeId: null });
        adsData.activeId = id;
        writeBotJson(path.join(BOT_DATA_DIR, 'obs-ads.json'), adsData);

        const activeItem = (adsData.items || []).find(ad => ad.id === id);
        await writeAudit(req, 'Selected Active OBS Advertisement', activeItem?.title || id);
        req.flash('success_msg', `Active advertisement set to "${activeItem?.title || 'Selected Ad'}".`);
    } catch (e) {
        console.error('Error selecting ad:', e);
        req.flash('error_msg', 'Failed to select active ad.');
    }
    res.redirect('/bot#ads');
});

// DELETE OBS ADVERTISEMENT
app.post('/bot/ads/delete', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'Unauthorized.');
        return res.redirect('/dashboard');
    }

    const { id } = req.body;
    if (!id) return res.redirect('/bot#ads');

    try {
        const adsData = readBotJson(path.join(BOT_DATA_DIR, 'obs-ads.json'), { items: [], activeId: null });
        const itemToDelete = (adsData.items || []).find(ad => ad.id === id);

        if (itemToDelete?.fileName) {
            const filePath = path.join(BOT_ADS_DIR, itemToDelete.fileName);
            fs.unlink(filePath, () => {});
        }

        adsData.items = (adsData.items || []).filter(ad => ad.id !== id);
        if (adsData.activeId === id) {
            adsData.activeId = adsData.items[0]?.id || null;
        }

        writeBotJson(path.join(BOT_DATA_DIR, 'obs-ads.json'), adsData);
        await writeAudit(req, 'Deleted OBS Advertisement', itemToDelete?.title || id);
        req.flash('success_msg', 'Advertisement deleted.');
    } catch (e) {
        console.error('Error deleting ad:', e);
        req.flash('error_msg', 'Failed to delete advertisement.');
    }
    res.redirect('/bot#ads');
});

// SET OBS AD ROTATION
app.post('/bot/ads/rotate', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'Unauthorized.');
        return res.redirect('/dashboard');
    }

    const seconds = Number(req.body.seconds);
    const intervalMs = Number.isFinite(seconds) && seconds >= 5 ? seconds * 1000 : null;

    try {
        const adsData = readBotJson(path.join(BOT_DATA_DIR, 'obs-ads.json'), { items: [], activeId: null });
        adsData.rotationIntervalMs = intervalMs;
        adsData.rotationStartedAt = intervalMs ? new Date().toISOString() : null;
        writeBotJson(path.join(BOT_DATA_DIR, 'obs-ads.json'), adsData);

        await writeAudit(req, intervalMs ? 'Configured OBS Ad Rotation' : 'Stopped OBS Ad Rotation', intervalMs ? `${seconds}s interval` : 'Disabled');
        req.flash('success_msg', intervalMs ? `Ad rotation set to ${seconds} seconds.` : 'Ad rotation stopped.');
    } catch (e) {
        console.error('Error configuring ad rotation:', e);
        req.flash('error_msg', 'Failed to update rotation setting.');
    }
    res.redirect('/bot#ads');
});

// ADD INVITE WHITELIST USER
app.post('/bot/invites/add', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'Unauthorized.');
        return res.redirect('/dashboard');
    }

    const userId = (req.body.userId || '').toString().trim();
    if (!userId) {
        req.flash('error_msg', 'Discord User ID is required.');
        return res.redirect('/bot#invites');
    }

    try {
        let invites = readBotJson(path.join(BOT_DATA_DIR, 'allowed-invite-users.json'), []);
        if (!Array.isArray(invites)) invites = invites?.users || [];

        const hasUser = invites.some((entry) => {
            const id = typeof entry === 'object' && entry !== null ? (entry.userId || entry.id) : entry;
            return String(id).trim() === userId;
        });

        if (!hasUser) {
            invites.push(userId);
            writeBotJson(path.join(BOT_DATA_DIR, 'allowed-invite-users.json'), invites);
            const botResult = await sendBotApiPost('/admin/api/invites', { userId, allowed: 'true' });
            if (!botResult?.ok) {
                req.flash('error_msg', 'Saved locally, but DrowsyBot did not accept the whitelist update.');
                return res.redirect('/bot#invites');
            }
            await writeAudit(req, 'Added Discord Invite Whitelist Exception', userId);
            req.flash('success_msg', `Added User ID ${userId} to invite whitelist.`);
        } else {
            req.flash('error_msg', 'User ID is already in the whitelist.');
        }
    } catch (e) {
        console.error('Error adding invite exception:', e);
        req.flash('error_msg', 'Failed to add invite exception.');
    }
    res.redirect('/bot#invites');
});

// REMOVE INVITE WHITELIST USER
app.post('/bot/invites/remove', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'Unauthorized.');
        return res.redirect('/dashboard');
    }

    const userId = (req.body.userId || '').toString().trim();
    if (!userId) return res.redirect('/bot#invites');

    try {
        let invites = readBotJson(path.join(BOT_DATA_DIR, 'allowed-invite-users.json'), []);
        if (!Array.isArray(invites)) invites = invites?.users || [];

        invites = invites.filter(entry => {
            const id = typeof entry === 'object' && entry !== null ? (entry.userId || entry.id) : entry;
            return String(id).trim() !== userId;
        });
        writeBotJson(path.join(BOT_DATA_DIR, 'allowed-invite-users.json'), invites);
        const botResult = await sendBotApiPost('/admin/api/invites', { userId, allowed: 'false' });
        if (!botResult?.ok) {
            req.flash('error_msg', 'Removed locally, but DrowsyBot did not accept the whitelist update.');
            return res.redirect('/bot#invites');
        }
        await writeAudit(req, 'Removed Discord Invite Whitelist Exception', userId);
        req.flash('success_msg', `Removed User ID ${userId} from invite whitelist.`);
    } catch (e) {
        console.error('Error removing invite exception:', e);
        req.flash('error_msg', 'Failed to remove invite exception.');
    }
    res.redirect('/bot#invites');
});

// UPDATE GENERAL BOT CONFIG
app.post('/bot/config', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'Unauthorized.');
        return res.redirect('/dashboard');
    }

    const {
        guildId,
        unbelievaboatPrefix,
        obsHttpPort,
        obsHttpHost
    } = req.body;

    const updates = {};
    if (guildId) updates.GUILD_ID = guildId.trim();
    if (unbelievaboatPrefix) updates.UNBELIEVABOAT_PREFIX = unbelievaboatPrefix.trim();
    if (obsHttpPort) updates.OBS_HTTP_PORT = Number(obsHttpPort) || 8080;
    if (obsHttpHost) updates.OBS_HTTP_HOST = obsHttpHost.trim();

    const success = updateBotEnv(BOT_ENV_FILE, updates);
    if (success) {
        await writeAudit(req, 'Updated Bot Core Parameters', JSON.stringify(updates));
        req.flash('success_msg', 'Bot environment parameters updated.');
    } else {
        req.flash('error_msg', 'Failed to update bot parameters.');
    }
    res.redirect('/bot#config');
});

// SEND A ONE-OFF DM DELIVERY TEST TO A SELECTED STAFF MEMBER.
app.post('/bot/password-reset/probe', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'Unauthorized.');
        return res.redirect('/dashboard');
    }

    const targetDiscordId = normalizeDiscordId(req.body.targetDiscordId);
    if (!targetDiscordId) {
        req.flash('error_msg', 'Select a staff member with a valid Discord ID.');
        return res.redirect('/bot#config');
    }

    const targetUser = await db.collection('users').findOne(
        { 'login.discordId': targetDiscordId },
        { projection: { displayName: 1, discordUser: 1 } }
    );
    if (!targetUser) {
        req.flash('error_msg', 'The selected staff member was not found.');
        return res.redirect('/bot#config');
    }

    const targetName = targetUser.displayName || targetUser.discordUser || targetDiscordId;
    const probeMessage = [
        '🧪 Drowsy Vocals DM delivery test.',
        '',
        'This is a one-off test message from Drowsy Vocals management. No action is required.'
    ].join('\n');

    try {
        const probeDelivery = await sendBotDirectMessageDetailed(targetDiscordId, probeMessage);
        if (!probeDelivery.success) {
            const status = probeDelivery.result?.status;
            const routedPath = probeDelivery.path || passwordResetDmPath;
            const detail = String(probeDelivery.result?.error || probeDelivery.error || 'Unknown bot API error.');
            if (status === 401) {
                req.flash('error_msg', `DM probe failed: bot API authentication was rejected on ${routedPath}.`);
            } else if ([404, 405].includes(Number(status))) {
                req.flash('error_msg', `DM probe failed: no DM route accepted the request (last attempted ${routedPath}).`);
            } else if (detail.toLowerCase().includes('no mutual guild')) {
                req.flash('error_msg', `DM probe failed for ${targetName} on ${routedPath}: ${detail.slice(0, 200)}`);
            } else {
                req.flash('error_msg', `DM probe failed on ${routedPath}: ${detail.slice(0, 200)}`);
            }
            console.error('DM probe routing diagnostics:', {
                attemptedPaths: probeDelivery.attemptedPaths,
                finalPath: routedPath,
                status,
                targetDiscordId,
                error: detail
            });
            return res.redirect('/bot#config');
        }

        await writeAudit(req, 'Sent Discord DM delivery test', `Test DM sent to ${targetName} (${targetDiscordId}) via ${probeDelivery.path}`);
        req.flash('success_msg', `Test DM sent to ${targetName}.`);
        return res.redirect('/bot#config');
    } catch (error) {
        console.error('Error sending Discord DM delivery test:', error);
        req.flash('error_msg', 'Unable to send a DM probe right now.');
        return res.redirect('/bot#config');
    }
});

// WEB STAGE CONTROLLER ACTIONS (BOT API FORWARDER)
async function sendBotApiPost(pathname, bodyParams = {}) {
    const botApi = getBotApiConfig();
    const url = `${botApi.baseUrl}${pathname}`;

    try {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 2000);
        try {
            const res = await fetch(url, {
                method: 'POST',
                headers: { ...botApi.headers, 'Content-Type': 'application/x-www-form-urlencoded' },
                body: new URLSearchParams(bodyParams).toString(),
                signal: controller.signal
            });
            if (res.ok) {
                return await res.json();
            }
            console.error(`Bot API returned HTTP ${res.status} on ${pathname}`);
        } finally {
            clearTimeout(timeout);
        }
    } catch (error) {
        const reason = error.name === 'AbortError' ? 'request timed out' : 'service unreachable';
        console.error(`Bot API error on ${pathname}: ${reason}:`, error.message);
    }
    return null;
}

function getPasswordResetDmPaths() {
    const deduped = new Set([passwordResetDmPath, ...PASSWORD_RESET_DM_ROUTE_FALLBACKS].map((route) => normalizeBotApiPath(route, '/actions/direct-message')));
    return [...deduped];
}

async function sendBotApiPostDetailed(pathname, bodyParams = {}, timeoutMs = 5000) {
    const botApi = getBotApiConfig();
    const cleanPath = normalizeBotApiPath(pathname, '/');
    if (!botApi.baseUrl) {
        return { ok: false, status: null, path: cleanPath, error: 'BOT_API_URL is not configured.' };
    }

    const url = `${botApi.baseUrl}${cleanPath}`;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);

    try {
        const res = await fetch(url, {
            method: 'POST',
            headers: { ...botApi.headers, 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams(bodyParams).toString(),
            signal: controller.signal
        });
        const rawPayload = await res.text();
        let payload = {};
        if (rawPayload) {
            try {
                payload = JSON.parse(rawPayload);
            } catch {
                payload = { raw: rawPayload };
            }
        }

        const successBlocked = payload && (payload.ok === false || payload.success === false);
        if (res.ok && !successBlocked) {
            return { ok: true, status: res.status, path: cleanPath, payload };
        }

        return {
            ok: false,
            status: res.status,
            path: cleanPath,
            payload,
            error: String(payload.error || payload.message || rawPayload || `HTTP ${res.status}`)
        };
    } catch (error) {
        if (error.name === 'AbortError') {
            return { ok: false, status: null, path: cleanPath, error: `Bot API request timed out after ${timeoutMs}ms.` };
        }
        return { ok: false, status: null, path: cleanPath, error: `Bot API unreachable: ${error.message}` };
    } finally {
        clearTimeout(timeout);
    }
}

function formatDiscordDmMessage(message) {
    const cleanMessage = (message || '').toString().trim().replace(/\r\n?/g, '\n');
    const formattedMessage = cleanMessage.split('\n').map((line, index) => {
        if (!line.trim()) return '';
        if (index === 0) return `**${line.trim()}**`;
        const label = line.match(/^([^:\n]{1,40}):\s*(.*)$/);
        return label ? `**${label[1]}:** ${label[2]}` : line;
    }).join('\n').replace(/\n{3,}/g, '\n\n');

    return formattedMessage.length <= 1900 ? formattedMessage : cleanMessage;
}

async function sendBotDirectMessageDetailed(discordId, message) {
    const cleanDiscordId = (discordId || '').toString().trim();
    const cleanMessage = formatDiscordDmMessage(message);
    if (!cleanDiscordId || !cleanMessage) {
        return { success: false, attemptedPaths: [], error: 'Discord ID and message are required.' };
    }

    const dmPayload = {
        userId: cleanDiscordId,
        discordId: cleanDiscordId,
        targetUserId: cleanDiscordId,
        recipientId: cleanDiscordId,
        message: cleanMessage,
        content: cleanMessage
    };
    const dmPaths = getPasswordResetDmPaths();
    let lastResult = null;
    for (const dmPath of dmPaths) {
        const result = await sendBotApiPostDetailed(dmPath, dmPayload, 7000);
        if (result.ok) {
            return { success: true, path: dmPath, result, attemptedPaths: dmPaths };
        }

        lastResult = result;
        const shouldTryFallback = [404, 405].includes(Number(result.status));
        if (!shouldTryFallback) break;
    }

    return { success: false, path: lastResult?.path, result: lastResult, attemptedPaths: dmPaths };
}

function sendPdLogsWebhook(title, color, fields) {
    sendDiscordWebhook({ title, color, fields }, 'pdLogs');
}

// ADVANCE TO NEXT SINGER
app.post('/bot/stage/next', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) return res.redirect('/dashboard');
    const result = await sendBotApiPost('/admin/api/stage/next', { guildId: req.body.guildId, channelId: req.body.channelId });
    if (result?.ok) {
        req.flash('success_msg', `Advanced to next performer${result.result?.currentSpeaker ? ` (<@${result.result.currentSpeaker}>)` : ' (Open Mic)'}.`);
    } else {
        req.flash('error_msg', 'Failed to advance stage queue. Is the bot running?');
    }
    res.redirect('/bot#stage-queue');
});

app.post('/bot/stage/stop', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) return res.redirect('/dashboard');
    const result = await sendBotApiPost('/admin/api/stage/stop', { guildId: req.body.guildId, channelId: req.body.channelId });
    req.flash(result?.ok ? 'success_msg' : 'error_msg', result?.ok ? 'Stage stopped.' : 'Failed to stop stage.');
    res.redirect('/bot#stage-queue');
});

app.post('/bot/stage/start', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) return res.redirect('/dashboard');
    const result = await sendBotApiPost('/admin/api/stage/start', {
        guildId: req.body.guildId,
        channelId: req.body.channelId,
        hostId: req.body.hostId,
        announcementChannelId: req.body.announcementChannelId
    });
    req.flash(result?.ok ? 'success_msg' : 'error_msg', result?.ok ? 'Stage started.' : 'Failed to start stage.');
    res.redirect('/bot#stage-queue');
});

app.post('/bot/stage/clear', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) return res.redirect('/dashboard');
    const result = await sendBotApiPost('/admin/api/stage/clear', { guildId: req.body.guildId, channelId: req.body.channelId });
    req.flash(result?.ok ? 'success_msg' : 'error_msg', result?.ok ? `Cleared ${result.result?.cleared || 0} singers.` : 'Failed to clear stage queue.');
    res.redirect('/bot#stage-queue');
});

app.post('/bot/stage/role', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) return res.redirect('/dashboard');
    const role = req.body.role === 'host' || req.body.role === 'cohost' ? req.body.role : 'uncohost';
    const result = await sendBotApiPost(`/admin/api/stage/${role}`, {
        guildId: req.body.guildId,
        channelId: req.body.channelId,
        userId: req.body.userId
    });
    req.flash(result?.ok ? 'success_msg' : 'error_msg', result?.ok ? `Stage ${role === 'host' ? 'host' : role === 'cohost' ? 'co-host' : 'co-host removal'} updated.` : 'Failed to update stage role.');
    res.redirect('/bot#stage-queue');
});

// TOGGLE INTERMISSION RADIO
app.post('/bot/stage/radio', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) return res.redirect('/dashboard');
    const result = await sendBotApiPost('/admin/api/stage/radio', { guildId: req.body.guildId, channelId: req.body.channelId });
    if (result?.ok) {
        req.flash('success_msg', `Intermission radio ${result.result?.status === 'started' ? 'STARTED' : 'STOPPED'}.`);
    } else {
        req.flash('error_msg', 'Failed to toggle radio.');
    }
    res.redirect('/bot#stage-queue');
});

// TOGGLE QUEUE JOIN PERMISSION
app.post('/bot/stage/join-toggle', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) return res.redirect('/dashboard');
    const acceptingJoins = req.body.acceptingJoins === 'true';
    const result = await sendBotApiPost('/admin/api/stage/join-toggle', { guildId: req.body.guildId, channelId: req.body.channelId, acceptingJoins });
    if (result?.ok) {
        req.flash('success_msg', `Queue is now ${acceptingJoins ? 'OPEN for new singers' : 'CLOSED to new joins'}.`);
    } else {
        req.flash('error_msg', 'Failed to update queue state.');
    }
    res.redirect('/bot#stage-queue');
});

// REMOVE USER FROM QUEUE
app.post('/bot/stage/remove-user', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) return res.redirect('/dashboard');
    const result = await sendBotApiPost('/admin/api/stage/remove-user', { guildId: req.body.guildId, channelId: req.body.channelId, userId: req.body.userId });
    if (result?.ok) {
        req.flash('success_msg', `Removed user from stage queue.`);
    } else {
        req.flash('error_msg', 'Failed to remove user from queue.');
    }
    res.redirect('/bot#stage-queue');
});

// Pull Discord display names for one user or all users.
app.post('/bot/sync-member', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) return res.redirect('/dashboard');

    const { discordId } = req.body;

    try {
        let targets = [];
        if (discordId === 'ALL') {
            targets = await db.collection('users').find({}, { projection: { displayName: 1, 'login.discordId': 1 } }).toArray();
        } else if (discordId) {
            const single = await db.collection('users').findOne({ 'login.discordId': discordId }, { projection: { displayName: 1, 'login.discordId': 1 } });
            if (single) targets = [single];
        }

        if (targets.length === 0) {
            req.flash('error_msg', 'No valid target users to sync.');
            return res.redirect('/bot#rolesync');
        }

        let syncedCount = 0;
        let updatedCount = 0;
        let errors = [];
        for (const user of targets) {
            const label = user.displayName || user.login.discordId;
            try {
                const resp = await botService.syncBot({
                    discordId: user.login.discordId
                });
                const discordDisplayName = resp?.results?.discordDisplayName;
                if (!discordDisplayName) {
                    errors.push(`${label}: Bot returned no Discord display name.`);
                } else if (discordDisplayName !== user.displayName) {
                    const updateResult = await db.collection('users').updateOne(
                        { 'login.discordId': user.login.discordId },
                        { $set: { displayName: discordDisplayName } }
                    );
                    if (updateResult.matchedCount === 0) {
                        errors.push(`${label}: No roster record matched Discord ID ${user.login.discordId}.`);
                    } else {
                        updatedCount++;
                    }
                }
                if (resp?.ok) {
                    syncedCount++;
                } else if (resp?.error) {
                    errors.push(`${label}: ${resp.error}`);
                } else if (resp?.results?.errors?.length) {
                    errors.push(`${label}: ${resp.results.errors.join(' | ')}`);
                } else if (resp) {
                    errors.push(`${label}: Discord sync returned no successful changes.`);
                }
            } catch (error) {
                errors.push(`${label}: ${error.message || 'Bot API request failed.'}`);
            }
        }

        await writeAudit(req, 'Triggered Discord Role & Display Name Sync', `${syncedCount} of ${targets.length} members synchronized`);

        if (syncedCount > 0) {
            const failureDetails = errors.length ? ` First failures: ${errors.slice(0, 3).join(' | ')}` : '';
            req.flash('success_msg', `Pulled Discord display names into the roster: ${updatedCount} roster record(s) updated from ${syncedCount} Discord member(s).${errors.length ? ` (${errors.length} issue(s)).` : ''}${failureDetails}`);
        } else {
            req.flash('error_msg', errors.length
                ? `Sync failed: ${errors.slice(0, 3).join(' | ')}`
                : 'Sync failed. DrowsyBot is not reachable from the management portal.');
        }
    } catch (e) {
        console.error('Error during role sync:', e);
        req.flash('error_msg', e.message || 'Encountered an error while synchronizing Discord roles.');
    }

    res.redirect('/bot#rolesync');
});

// SEND A VALIDATED ANNOUNCEMENT THROUGH THE BOT API
app.post('/bot/announcement', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'Unauthorized.');
        return res.redirect('/dashboard');
    }

    const message = String(req.body.message || '').trim();
    const guildId = String(req.body.guildId || '').trim();
    const channelId = String(req.body.channelId || '').trim();
    if (!guildId || !channelId || !message || message.length > 4000) {
        req.flash('error_msg', 'Choose an authorized destination and enter a message up to 4000 characters.');
        return res.redirect('/bot');
    }

    try {
        await botService.sendAnnouncement({
            guildId,
            channelId,
            message,
            title: String(req.body.title || '').trim().slice(0, 256),
            color: String(req.body.color || '').trim(),
        });
        await writeAudit(req, 'Sent Discord Bot Announcement', `Guild ${guildId}, channel ${channelId}`);
        req.flash('success_msg', 'Announcement sent through DrowsyBot.');
    } catch (error) {
        console.error('Bot announcement failed:', error.message);
        req.flash('error_msg', error.message || 'Discord action failed.');
    }
    res.redirect('/bot');
});

// USER LOGIN (WITH BRUTE-FORCE RATE LIMITING & SESSION REGENERATION)
async function sendPasswordResetDiscordDm(discordId, resetLink) {
    const message = [
        '🔐 Drowsy Vocals password reset requested.',
        '',
        `Use this secure link to set a new password (expires in ${PASSWORD_RESET_TOKEN_TTL_MINUTES} minutes):`,
        resetLink,
        '',
        'If you did not request this, you can safely ignore this message.'
    ].join('\n');

    return sendBotDirectMessage(discordId, message);
}

async function sendBotDirectMessage(discordId, message) {
    const delivery = await sendBotDirectMessageDetailed(discordId, message);
    if (!delivery.success) {
        const result = delivery.result;
        console.error('Discord DM delivery failed through portal:', {
            recipientId: (discordId || '').toString().trim() || null,
            attemptedPaths: delivery.attemptedPaths,
            path: delivery.path || result?.path || null,
            status: result?.status ?? null,
            error: String(result?.error || delivery.error || 'Unknown bot API error.')
        });
        return false;
    }
    return true;
}

function normalizeDiscordId(value) {
    const candidate = (value || '').toString().trim();
    return /^\d{17,20}$/.test(candidate) ? candidate : null;
}

function getEventAssignmentRecipients(event = {}) {
    const assignments = [
        { roleLabel: 'Host', discordId: normalizeDiscordId(event.host) },
        { roleLabel: 'Co-Host', discordId: normalizeDiscordId(event.coHost) },
        { roleLabel: 'Admin on Duty', discordId: normalizeDiscordId(event.admin) }
    ].filter((entry) => Boolean(entry.discordId));

    const recipientMap = new Map();
    assignments.forEach((entry) => {
        if (!recipientMap.has(entry.discordId)) {
            recipientMap.set(entry.discordId, new Set());
        }
        recipientMap.get(entry.discordId).add(entry.roleLabel);
    });

    return [...recipientMap.entries()].map(([discordId, roles]) => ({
        discordId,
        roles: [...roles]
    }));
}

function getDiscordTimestampLabel(dateIso) {
    const timestamp = Math.floor(new Date(dateIso).getTime() / 1000);
    if (!Number.isFinite(timestamp) || timestamp <= 0) return dateIso || 'TBD';
    return `<t:${timestamp}:F>`;
}

function sendEventAssignmentDms(event, type, actorDiscordId) {
    const recipients = getEventAssignmentRecipients(event);
    if (!recipients.length) return;

    const eventTitle = (event?.title || 'Untitled Event').toString();
    const eventStartLabel = getDiscordTimestampLabel(event?.scheduledStartTime);

    recipients.forEach(({ discordId, roles }) => {
        const roleLabel = roles.join(', ');
        let lines = [];

        if (type === 'created') {
            lines = [
                `📅 You were assigned to "${eventTitle}".`,
                `Role: ${roleLabel}`,
                `Starts: ${eventStartLabel}`,
                `Assigned by: <@${actorDiscordId}>`
            ];
        } else if (type === 'updated') {
            lines = [
                `✏️ "${eventTitle}" was updated.`,
                `Your role: ${roleLabel}`,
                `Starts: ${eventStartLabel}`,
                `Updated by: <@${actorDiscordId}>`
            ];
        } else if (type === 'cancelled') {
            lines = [
                `🗑️ "${eventTitle}" was cancelled and removed from schedule.`,
                `Your previous role: ${roleLabel}`,
                `Cancelled by: <@${actorDiscordId}>`
            ];
        } else if (type === 'reminder') {
            lines = [
                `⏰ Reminder: "${eventTitle}" starts in about ${EVENT_ASSIGNMENT_REMINDER_HOURS} hour(s).`,
                `Your role: ${roleLabel}`,
                `Start time: ${eventStartLabel}`
            ];
        } else {
            return;
        }

        sendBotDirectMessage(discordId, lines.join('\n'))
            .catch((error) => console.error('Failed to send event assignment DM:', error.message));
    });
}

app.get('/forgot-password', (req, res) => {
    if (req.session.loggedin) return res.redirect('/dashboard');
    res.render('pages/forgot-password');
});

app.post('/forgot-password', requireDatabase, async (req, res) => {
    if (req.session.loggedin) return res.redirect('/dashboard');

    const clientIp = req.ip || req.connection?.remoteAddress || 'unknown';
    const rateLimitKey = `forgot_password_${clientIp}`;

    if (!checkRateLimit(rateLimitKey, 6, 15 * 60 * 1000)) {
        req.flash('error_msg', 'Too many reset requests. Please wait 15 minutes and try again.');
        return res.redirect('/forgot-password');
    }

    const discordId = (req.body.discordId || '').toString().trim();
    if (!discordId) {
        recordRateLimitAttempt(rateLimitKey);
        req.flash('error_msg', 'Discord ID is required.');
        return res.redirect('/forgot-password');
    }

    recordRateLimitAttempt(rateLimitKey);

    const genericMessage = 'If that Discord ID is linked to an account, we sent reset instructions in Discord DMs.';

    try {
        const userDoc = await db.collection('users').findOne(
            { 'login.discordId': discordId },
            { projection: { suspended: 1, 'login.discordId': 1 } }
        );

        if (!userDoc || userDoc.suspended) {
            req.flash('success_msg', genericMessage);
            return res.redirect('/forgot-password');
        }

        const rawToken = crypto.randomBytes(32).toString('hex');
        const resetLink = buildPasswordResetLink(req, rawToken);

        if (!resetLink) {
            console.error('Password reset link generation failed: no public base URL configured.');
            req.flash('success_msg', genericMessage);
            return res.redirect('/forgot-password');
        }

        const dmSent = await sendPasswordResetDiscordDm(userDoc.login.discordId, resetLink);
        if (dmSent) {
            await db.collection('passwordResetTokens').updateOne(
                { discordId: userDoc.login.discordId },
                {
                    $set: {
                        discordId: userDoc.login.discordId,
                        tokenHash: hashPasswordResetToken(rawToken),
                        expiresAt: new Date(Date.now() + PASSWORD_RESET_TOKEN_TTL_MINUTES * 60 * 1000),
                        requestedAt: new Date(),
                        requestedIp: clientIp
                    }
                },
                { upsert: true }
            );
        } else {
            console.error(`Password reset DM delivery failed for Discord ID ${userDoc.login.discordId}.`);
        }

        req.flash('success_msg', genericMessage);
        res.redirect('/forgot-password');
    } catch (error) {
        console.error('Error handling forgot-password request:', error);
        req.flash('success_msg', genericMessage);
        res.redirect('/forgot-password');
    }
});

app.get('/reset-password', requireDatabase, async (req, res) => {
    if (req.session.loggedin) return res.redirect('/account');

    const token = (req.query.token || '').toString().trim();
    if (!isValidPasswordResetToken(token)) {
        req.flash('error_msg', 'That reset link is invalid or expired.');
        return res.redirect('/forgot-password');
    }

    try {
        const resetRecord = await db.collection('passwordResetTokens').findOne(
            {
                tokenHash: hashPasswordResetToken(token),
                expiresAt: { $gt: new Date() }
            },
            { projection: { _id: 1 } }
        );

        if (!resetRecord) {
            req.flash('error_msg', 'That reset link is invalid or expired.');
            return res.redirect('/forgot-password');
        }
    } catch (error) {
        console.error('Error validating password-reset token:', error);
        req.flash('error_msg', 'Unable to verify the reset link right now. Please try again.');
        return res.redirect('/forgot-password');
    }

    res.render('pages/reset-password', { token });
});

app.post('/reset-password', requireDatabase, async (req, res) => {
    if (req.session.loggedin) return res.redirect('/account');

    const clientIp = req.ip || req.connection?.remoteAddress || 'unknown';
    const rateLimitKey = `reset_password_${clientIp}`;

    if (!checkRateLimit(rateLimitKey, 10, 15 * 60 * 1000)) {
        req.flash('error_msg', 'Too many reset attempts. Please wait 15 minutes and try again.');
        return res.redirect('/forgot-password');
    }

    const token = (req.body.token || '').toString().trim();
    const newPassword = (req.body.newPassword || '').toString();
    const confirmPassword = (req.body.confirmPassword || '').toString();

    if (!isValidPasswordResetToken(token)) {
        recordRateLimitAttempt(rateLimitKey);
        req.flash('error_msg', 'That reset link is invalid or expired.');
        return res.redirect('/forgot-password');
    }

    if (!newPassword || !confirmPassword) {
        recordRateLimitAttempt(rateLimitKey);
        req.flash('error_msg', 'New password and confirmation are required.');
        return res.redirect(`/reset-password?token=${encodeURIComponent(token)}`);
    }

    if (newPassword.length < 8) {
        recordRateLimitAttempt(rateLimitKey);
        req.flash('error_msg', 'New password must be at least 8 characters.');
        return res.redirect(`/reset-password?token=${encodeURIComponent(token)}`);
    }

    if (newPassword !== confirmPassword) {
        recordRateLimitAttempt(rateLimitKey);
        req.flash('error_msg', 'New password and confirmation do not match.');
        return res.redirect(`/reset-password?token=${encodeURIComponent(token)}`);
    }

    try {
        const tokenHash = hashPasswordResetToken(token);
        const resetRecord = await db.collection('passwordResetTokens').findOne({
            tokenHash,
            expiresAt: { $gt: new Date() }
        });

        if (!resetRecord?.discordId) {
            recordRateLimitAttempt(rateLimitKey);
            req.flash('error_msg', 'That reset link is invalid or expired.');
            return res.redirect('/forgot-password');
        }

        const newHash = await bcrypt.hash(newPassword, saltRounds);
        const updateResult = await db.collection('users').updateOne(
            { 'login.discordId': resetRecord.discordId },
            {
                $set: { 'login.password': newHash },
                $unset: { mustResetPassword: '' }
            }
        );

        if (!updateResult.matchedCount) {
            await db.collection('passwordResetTokens').deleteOne({ _id: resetRecord._id });
            recordRateLimitAttempt(rateLimitKey);
            req.flash('error_msg', 'That account is no longer available. Contact management.');
            return res.redirect('/forgot-password');
        }

        await db.collection('passwordResetTokens').deleteOne({ _id: resetRecord._id });
        await db.collection('sessions').deleteMany({ 'session.currentuser': resetRecord.discordId });
        resetRateLimit(rateLimitKey);
        sendBotDirectMessage(
            resetRecord.discordId,
            '🔐 Your Drowsy Vocals password was reset successfully. If this was not you, contact management immediately.'
        ).catch((dmError) => console.error('Failed to send password-reset confirmation DM:', dmError.message));

        req.flash('success_msg', 'Password updated successfully. Please sign in with your new password.');
                res.redirect('/index?splash=1');
    } catch (error) {
        console.error('Error resetting password:', error);
        recordRateLimitAttempt(rateLimitKey);
        req.flash('error_msg', 'Unable to reset password right now. Please try again.');
        res.redirect(`/reset-password?token=${encodeURIComponent(token)}`);
    }
});

app.post('/login', requireDatabase, async (req, res) => {
    const clientIp = req.ip || req.connection?.remoteAddress || 'unknown';
    const rateLimitKey = `login_${clientIp}`;

    if (!checkRateLimit(rateLimitKey, 10, 15 * 60 * 1000)) {
        req.flash('error_msg', 'Too many failed login attempts. Please wait 15 minutes and try again.');
        return res.redirect('/');
    }

    const discordId = (req.body.discordId || '').toString().trim();
    const password = (req.body.password || '').toString();

    if (!discordId || !password) {
        recordRateLimitAttempt(rateLimitKey);
        req.flash('error_msg', 'Discord ID and password are required.');
        return res.redirect('/');
    }

    try {
        const userDoc = await db.collection('users').findOne({ 'login.discordId': discordId });

        if (!userDoc || !userDoc.login?.password) {
            recordRateLimitAttempt(rateLimitKey);
            req.flash('error_msg', 'Invalid Discord ID or password.');
            return res.redirect('/');
        }

        const isMatch = await bcrypt.compare(password, userDoc.login.password);

        if (!isMatch) {
            recordRateLimitAttempt(rateLimitKey);
            req.flash('error_msg', 'Invalid Discord ID or password.');
            return res.redirect('/');
        }

        if (userDoc.suspended) {
            recordRateLimitAttempt(rateLimitKey);
            req.flash('error_msg', 'Your account has been suspended. Please contact management.');
            return res.redirect('/');
        }

        // Successful authentication: clear brute force counter
        resetRateLimit(rateLimitKey);

        // Regenerate session ID to prevent Session Fixation attacks
        const currentAccountType = userDoc.accountType;
        const currentIsDeveloper = Boolean(userDoc.isDeveloper);

        req.session.regenerate((regenError) => {
            if (regenError) {
                console.error('Session regeneration failed:', regenError);
                return res.status(500).send('Unable to initialize secure session.');
            }

            req.session.loggedin = true;
            req.session.currentuser = discordId;
            req.session.accountType = currentAccountType;
            req.session.isDeveloper = currentIsDeveloper;
            req.session.termsAcceptedVersion = userDoc.termsAcceptance?.version === TERMS_VERSION ? TERMS_VERSION : null;

            // Update lastSeen immediately on login and notify on new login IPs.
            db.collection('users').findOneAndUpdate(
                { 'login.discordId': discordId },
                {
                    $set: {
                        lastSeen: new Date(),
                        'security.lastLoginAt': new Date(),
                        'security.lastLoginIp': clientIp
                    }
                },
                { projection: { 'security.lastLoginIp': 1 }, returnDocument: 'before' }
            ).then((previousUser) => {
                const previousIp = (previousUser?.security?.lastLoginIp || '').toString().trim();
                if (previousIp && previousIp !== clientIp && clientIp !== 'unknown') {
                    const ipAlertMessage = [
                        '🔔 New login detected for your Drowsy Vocals account.',
                        `Current IP: ${clientIp}`,
                        `Previous IP: ${previousIp}`,
                        'If this was not you, change your password immediately and contact management.'
                    ].join('\n');
                    sendBotDirectMessage(discordId, ipAlertMessage)
                        .catch((dmError) => console.error('Failed to send login security DM:', dmError.message));
                }
            }).catch((err) => console.error('Login presence update failed:', err.message));

            req.session.save((saveError) => {
                if (saveError) {
                    console.error('Session save error:', saveError);
                    return res.status(500).send('Unable to create login session.');
                }
                res.redirect(userDoc.termsAcceptance?.version === TERMS_VERSION ? '/dashboard' : '/terms');
            });
        });
    } catch (error) {
        console.error('Error during login:', error);
        req.flash('error_msg', 'Unable to log in right now. Please try again.');
        res.redirect('/');
    }
});

// USER LOGOUT
app.get('/logout', (req, res) => {
    const currentDiscordId = req.session?.currentuser;
    if (isDatabaseReady && db && currentDiscordId) {
        db.collection('users').updateOne(
            { 'login.discordId': currentDiscordId },
            { $unset: { lastSeen: '' } }
        ).catch((err) => console.error('Logout presence update failed:', err.message));
    }

    req.session.destroy((error) => {
        if (error) {
            console.error('Logout session error:', error);
        }
        res.clearCookie('connect.sid');
        res.redirect('/');
    });
});

// HOUSE POINTS & COMPETITION LEADERBOARD
app.get('/house-points', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    try {
        const [settings, users, pointsLog] = await Promise.all([
            getSettings(),
            db.collection('users').find({}, { projection: { 'login.password': 0 } }).toArray(),
            db.collection('housePointsLog').find().sort({ createdAt: -1 }).limit(30).toArray()
        ]);

        const houseColorMap = Object.fromEntries((settings?.houses || []).map(h => [h.name, h.color]));

        // Calculate House Standings (Excluding 'Exempt' from house competition)
        const isExempt = (name) => (name || '').toString().trim().toLowerCase() === 'exempt';
        const houseStats = {};
        (settings?.houses || []).forEach(h => {
            if (!isExempt(h.name)) {
                houseStats[h.name] = { name: h.name, color: h.color, totalPoints: 0, memberCount: 0 };
            }
        });

        users.forEach(u => {
            if (u.house && !isExempt(u.house)) {
                if (!houseStats[u.house]) {
                    houseStats[u.house] = { name: u.house, color: houseColorMap[u.house] || '#888', totalPoints: 0, memberCount: 0 };
                }
                houseStats[u.house].totalPoints += Number(u.housePoints) || 0;
                houseStats[u.house].memberCount += 1;
            }
        });

        const houseStandings = Object.values(houseStats).sort((a, b) => b.totalPoints - a.totalPoints);

        // Top 15 Individual Staff Members
        const topUsers = users
            .slice()
            .sort((a, b) => (Number(b.housePoints) || 0) - (Number(a.housePoints) || 0))
            .slice(0, 15);

        const isManager = hasManagementAccess(req);

        res.render('pages/house-points', {
            page: 'house-points',
            houseStandings,
            topUsers,
            users: users.sort((a, b) => (a.displayName || a.discordUser || '').localeCompare(b.displayName || b.discordUser || '')),
            pointsLog,
            houseColorMap,
            isManager
        });
    } catch (error) {
        console.error('Error loading house points:', error);
        res.status(500).send('Error loading house points.');
    }
});

// AWARD OR DEDUCT HOUSE POINTS (MANAGEMENT ONLY)
app.post('/house-points/award', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to award house points.');
        return res.redirect('/house-points');
    }

    const { discordId, amount, reason } = req.body;
    const cleanDiscordIds = (Array.isArray(discordId) ? discordId : [discordId])
        .map((id) => (id || '').toString().trim())
        .filter(Boolean)
        .filter((id, index, ids) => ids.indexOf(id) === index);
    const cleanAmount = Number(amount);
    const cleanReason = (reason || '').toString().trim();

    if (!cleanDiscordIds.length || !Number.isFinite(cleanAmount) || !cleanReason) {
        req.flash('error_msg', 'At least one staff member, a valid point amount, and a reason are required.');
        return res.redirect('/house-points');
    }

    try {
        const targetUsers = await db.collection('users')
            .find({ 'login.discordId': { $in: cleanDiscordIds } })
            .toArray();
        const targetUsersById = new Map(targetUsers.map((user) => [user.login.discordId, user]));
        const missingDiscordIds = cleanDiscordIds.filter((id) => !targetUsersById.has(id));
        if (missingDiscordIds.length) {
            req.flash('error_msg', 'One or more selected staff members could not be found.');
            return res.redirect('/house-points');
        }

        const actor = await db.collection('users').findOne(
            { 'login.discordId': req.session.currentuser },
            { projection: { displayName: 1, discordUser: 1 } }
        );

        let recordedChanges = 0;
        for (const cleanDiscordId of cleanDiscordIds) {
            const targetUser = targetUsersById.get(cleanDiscordId);
            const currentPoints = Number(targetUser.housePoints) || 0;
            const effectiveAmount = getEffectiveHousePointAmount(currentPoints, cleanAmount);
            const newPoints = Math.max(0, currentPoints + effectiveAmount);

            await db.collection('users').updateOne(
                { 'login.discordId': cleanDiscordId },
                { $set: { housePoints: newPoints } }
            );

            const logEntry = {
                recipientId: cleanDiscordId,
                recipientName: targetUser.displayName || targetUser.discordUser || cleanDiscordId,
                recipientHouse: targetUser.house || null,
                amount: effectiveAmount,
                baseAmount: cleanAmount,
                reason: cleanReason,
                actorId: req.session.currentuser,
                actorName: actor?.displayName || actor?.discordUser || req.session.currentuser,
                source: 'manual',
                createdAt: new Date().toISOString()
            };

            await db.collection('housePointsLog').insertOne(logEntry);
            await writeAudit(req, 'Awarded House Points', `${effectiveAmount >= 0 ? '+' : ''}${effectiveAmount} pts to ${logEntry.recipientName} (${cleanReason})`);

            sendDiscordWebhook({
                title: effectiveAmount >= 0 ? '# 🏆 House Points Awarded! 🏆' : '# ⚠️ House Points Deducted ⚠️',
                color: effectiveAmount >= 0 ? 0xFBBF24 : 0xEF4444,
                fields: [
                    { name: 'Staff Member', value: `${logEntry.recipientName} (<@${cleanDiscordId}>)`, inline: true },
                    { name: 'House', value: targetUser.house || 'None', inline: true },
                    { name: 'Change', value: `${effectiveAmount >= 0 ? '+' : ''}${effectiveAmount} Pts (Total: ${newPoints})`, inline: true },
                    { name: 'Reason', value: cleanReason },
                    { name: 'Awarded By', value: `<@${req.session.currentuser}>` }
                ]
            }, 'housePoints');

            createNotification(
                cleanDiscordId,
                effectiveAmount >= 0 ? 'House points awarded' : 'House points deducted',
                `${effectiveAmount >= 0 ? '+' : ''}${effectiveAmount} house points were recorded for your account.`,
                '/house-points'
            ).catch((error) => console.error('Failed to create house-points notification:', error.message));
            recordedChanges += 1;
        }

        broadcastDataUpdate('users');
        req.flash('success_msg', `Recorded point change for ${recordedChanges} staff member${recordedChanges === 1 ? '' : 's'}. Awards are doubled for accounts already at ${HOUSE_POINT_DOUBLING_THRESHOLD} or more points.`);
        res.redirect('/house-points');
    } catch (error) {
        console.error('Error awarding points:', error);
        req.flash('error_msg', 'Failed to update points.');
        res.redirect('/house-points');
    }
});

// RESET ALL CURRENT HOUSE POINTS (MANAGEMENT ONLY)
app.post('/house-points/reset', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to reset house points.');
        return res.redirect('/house-points');
    }

    try {
        const resetAt = new Date().toISOString();
        const actor = await db.collection('users').findOne(
            { 'login.discordId': req.session.currentuser },
            { projection: { displayName: 1, discordUser: 1 } }
        );
        const actorName = actor?.displayName || actor?.discordUser || req.session.currentuser;
        const resetResult = await db.collection('users').updateMany(
            {
                $or: [
                    { housePoints: { $exists: true, $ne: 0 } },
                    { voicePointMinutes: { $exists: true, $gt: 0 } }
                ]
            },
            { $set: { housePoints: 0, voicePointMinutes: 0 } }
        );
        const announcement = `House points have been reset to 0 for a new competition cycle by ${actorName}.`;

        await db.collection('announcements').insertOne({
            content: announcement,
            createdBy: req.session.currentuser,
            createdByName: actorName,
            createdAt: resetAt.slice(0, 19),
            expiresAt: null,
            pinned: true
        });
        await writeAudit(req, 'Reset House Points', `${resetResult.modifiedCount} user account(s) reset to 0`);
        broadcastDataUpdate('users');
        req.flash('success_msg', `House points reset to 0 for ${resetResult.modifiedCount} user account(s), and a bulletin announcement was posted.`);
    } catch (error) {
        console.error('Error resetting house points:', error);
        req.flash('error_msg', 'Failed to reset house points.');
    }

    res.redirect('/house-points');
});

// AWARD CUSTOM STAFF BADGE / COMMENDATION (MANAGEMENT ONLY)
app.post('/badges/award', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to award staff badges.');
        return res.redirect('/roster');
    }

    const { discordId, name, icon, description } = req.body;
    const cleanDiscordId = (discordId || '').toString().trim();
    const cleanName = (name || '').toString().trim();
    const cleanIcon = (icon || '🌟').toString().trim() || '🌟';
    const cleanDesc = (description || '').toString().trim();

    if (!cleanDiscordId || !cleanName) {
        req.flash('error_msg', 'Target staff member and badge title are required.');
        return res.redirect('/roster');
    }

    try {
        const targetUser = await db.collection('users').findOne({ 'login.discordId': cleanDiscordId });
        if (!targetUser) {
            req.flash('error_msg', 'Target staff member not found.');
            return res.redirect('/roster');
        }

        const actor = await db.collection('users').findOne(
            { 'login.discordId': req.session.currentuser },
            { projection: { displayName: 1, discordUser: 1 } }
        );

        const badgeItem = {
            id: crypto.randomUUID(),
            name: cleanName,
            icon: cleanIcon,
            description: cleanDesc || 'Awarded for exceptional service and community contribution.',
            awardedBy: req.session.currentuser,
            awardedByName: actor?.displayName || actor?.discordUser || req.session.currentuser,
            awardedAt: new Date().toISOString()
        };

        await db.collection('users').updateOne(
            { 'login.discordId': cleanDiscordId },
            { $push: { customBadges: badgeItem } }
        );

        await writeAudit(
            req,
            'Awarded Staff Badge',
            `${cleanIcon} "${cleanName}" awarded to ${targetUser.displayName || targetUser.discordUser || cleanDiscordId}`
        );

        sendDiscordWebhook({
            title: `🌟 Special Staff Commendation Awarded!`,
            color: 0xF59E0B,
            fields: [
                { name: 'Recipient', value: `${targetUser.displayName || targetUser.discordUser} (<@${cleanDiscordId}>)`, inline: true },
                { name: 'Award / Badge', value: `${cleanIcon} **${cleanName}**`, inline: true },
                { name: 'Description', value: cleanDesc || 'For exceptional service and community contribution.' },
                { name: 'Awarded By', value: `<@${req.session.currentuser}>` }
            ]
        }, 'housePoints');

        createNotification(
            cleanDiscordId,
            'New staff badge awarded',
            `You received the badge "${cleanName}".`,
            '/account'
        ).catch((error) => console.error('Failed to create badge notification:', error.message));
        broadcastDataUpdate('users');
        req.flash('success_msg', `Awarded badge "${cleanName}" to ${targetUser.displayName || targetUser.discordUser}.`);
        res.redirect(req.headers.referer || '/roster');
    } catch (error) {
        console.error('Error awarding badge:', error);
        req.flash('error_msg', 'Failed to award badge.');
        res.redirect('/roster');
    }
});

// REMOVE CUSTOM STAFF BADGE (MANAGEMENT ONLY)
app.post('/badges/remove', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to remove staff badges.');
        return res.redirect('/roster');
    }

    const { discordId, badgeId } = req.body;
    const cleanDiscordId = (discordId || '').toString().trim();
    const cleanBadgeId = (badgeId || '').toString().trim();

    if (!cleanDiscordId || !cleanBadgeId) {
        req.flash('error_msg', 'Discord ID and badge ID are required.');
        return res.redirect('/roster');
    }

    try {
        const result = await db.collection('users').updateOne(
            { 'login.discordId': cleanDiscordId },
            { $pull: { customBadges: { id: cleanBadgeId } } }
        );

        if (result.modifiedCount > 0) {
            await writeAudit(req, 'Removed Staff Badge', `Badge ${cleanBadgeId} removed from ${cleanDiscordId}`);
            broadcastDataUpdate('users');
            req.flash('success_msg', 'Custom badge removed.');
        } else {
            req.flash('error_msg', 'Badge not found on user.');
        }

        res.redirect(req.headers.referer || '/roster');
    } catch (error) {
        console.error('Error removing badge:', error);
        req.flash('error_msg', 'Failed to remove badge.');
        res.redirect('/roster');
    }
});

// DASHBOARD
app.get('/dashboard', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    try {
        const currentDiscordId = req.session.currentuser;
        const [userDoc, announcements, users, settings] = await Promise.all([
            db.collection('users').findOne({ 'login.discordId': currentDiscordId }),
            db.collection('announcements').find({ $or: [{ expiresAt: { $exists: false } }, { expiresAt: null }, { expiresAt: { $gte: new Date().toISOString().slice(0, 10) } }] }).sort({ pinned: -1, createdAt: -1 }).limit(6).toArray(),
            db.collection('users').find({}, { projection: { displayName: 1, discordUser: 1, 'login.discordId': 1 } }).toArray(),
            getSettings()
        ]);

        const nameByDiscordId = new Map(users.map((user) => [user.login.discordId, user.displayName || user.discordUser || user.login.discordId]));
        const announcementsWithNames = announcements.map((announcement) => ({ ...announcement, createdByName: announcement.createdByName || nameByDiscordId.get(announcement.createdBy) || announcement.createdBy }));
        const currentDisplayName = userDoc?.displayName || userDoc?.discordUser || currentDiscordId;
        const accountType = userDoc ? userDoc.accountType : null;

        const totalStrikes = (userDoc?.strikes || []).reduce((sum, strike) => sum + (Number(strike.count) || 0), 0);
        const pendingLoaCount = (userDoc?.loaRequests || []).filter((request) => request.status === 'Pending').length;
        const currentWeek = getWeekStart(new Date());
        const attendedThisWeek = (userDoc?.attendance || []).some((record) => record.week === currentWeek && record.attended);

        let staffSummary = null;
        let pendingLoaTotal = 0;
        let pendingAppsTotal = 0;
        let newFeedbackTotal = 0;

        const isManager = hasManagementAccess(req);

        if (isManager) {
            const [allUsers, pendingApps, newFeedback] = await Promise.all([
                db.collection('users').find({}, { projection: { activity: 1, loaRequests: 1 } }).toArray(),
                db.collection('applications').countDocuments({ status: 'Pending' }),
                db.collection('feedback').countDocuments({ status: 'New' })
            ]);

            staffSummary = {
                total: allUsers.length,
                active: allUsers.filter((u) => u.activity === 'Active').length,
                inactive: allUsers.filter((u) => u.activity === 'Inactive').length,
                semiActive: allUsers.filter((u) => u.activity === 'Semi-Active').length,
                loa: allUsers.filter((u) => u.activity === 'LOA').length
            };

            pendingLoaTotal = allUsers.reduce((sum, u) => (
                sum + (u.loaRequests || []).filter((request) => request.status === 'Pending').length
            ), 0);

            pendingAppsTotal = pendingApps;
            newFeedbackTotal = newFeedback;
        }

        const houseColorMap = Object.fromEntries((settings?.houses || []).map(h => [h.name, h.color]));
        const shiftColorMap = Object.fromEntries((settings?.shifts || []).map(s => [s.name, s.color]));
        const activityColorMap = Object.fromEntries((settings?.activities || []).map(a => [a.name, a.color]));
        const userBadges = calculateUserBadges(userDoc, settings);

        res.render('pages/dashboard', {
            page: 'dashboard',
            user: userDoc,
            currentDisplayName,
            currentDiscordId,
            accountType,
            house: userDoc?.house || null,
            shift: userDoc?.shift || null,
            housePoints: userDoc?.housePoints ?? 0,
            activity: userDoc?.activity || 'Active',
            totalStrikes,
            pendingLoaCount,
            attendedThisWeek,
            staffSummary,
            pendingLoaTotal,
            pendingAppsTotal,
            newFeedbackTotal,
            canViewFeedback: hasFeedbackManagementAccess(req),
            isManager,
            announcements: announcementsWithNames,
            settings,
            houseColorMap,
            shiftColorMap,
            activityColorMap,
            badges: userBadges
        });
    } catch (error) {
        console.error('Error loading dashboard:', error);
        res.status(500).send('Error loading dashboard.');
    }
});

function sanitizePrivacyExportValue(value) {
    if (value instanceof Date) return value.toISOString();
    if (Buffer.isBuffer(value)) return { encoding: 'base64', data: value.toString('base64') };
    if (value && value._bsontype === 'ObjectId') return value.toHexString();
    if (Array.isArray(value)) return value.map(sanitizePrivacyExportValue);
    if (!value || typeof value !== 'object') return value;

    return Object.entries(value).reduce((result, [key, entry]) => {
        if (/password|token|secret|credential/i.test(key)) return result;
        result[key === '_id' ? 'id' : key] = sanitizePrivacyExportValue(entry);
        return result;
    }, Object.create(null));
}

async function buildPrivacyDataExport(discordId, requestId, completedAt, responseNote, publicBaseUrl) {
    const requestObjectId = new ObjectId(requestId);
    const exportUrl = (routePath) => `${publicBaseUrl}${routePath}`;
    const [
        user,
        applications,
        voiceSessions,
        housePoints,
        notifications,
        appeals,
        checkIns,
        feedback,
        eventFeedback,
        loas,
        reports,
        auditEntries,
        deletedHistory,
        privacyRequests,
        events,
        scheduledEvents,
        avatar,
        profileBackground
    ] = await Promise.all([
        db.collection('users').findOne({ 'login.discordId': discordId }),
        db.collection('applications').find({
            $or: [{ discordId }, { applicantDiscordId: discordId }]
        }).toArray(),
        db.collection('voiceActivitySessions').find({ userId: discordId }).sort({ startedAt: -1 }).toArray(),
        db.collection('housePointsLog').find({ recipientId: discordId }).sort({ createdAt: -1 }).toArray(),
        db.collection('notifications').find({ recipientId: discordId }).sort({ createdAt: -1 }).toArray(),
        db.collection('strikeAppeals').find({ applicantDiscordId: discordId }).sort({ submittedAt: -1 }).toArray(),
        db.collection('checkIns').find({ targetDiscordId: discordId }).sort({ createdAt: -1 }).toArray(),
        db.collection('feedback').find({
            $or: [{ discordId }, { submittedByDiscordId: discordId }]
        }).sort({ submittedAt: -1 }).toArray(),
        db.collection('eventFeedback').find({ submittedByDiscordId: discordId }).sort({ submittedAt: -1 }).toArray(),
        db.collection('loas').find({ discordId }).sort({ createdAt: -1 }).toArray(),
        db.collection('reports').find({ discordId }).sort({ _id: -1 }).toArray(),
        db.collection('auditLog').find({ actor: discordId }).sort({ createdAt: -1 }).toArray(),
        db.collection('deletedUserHistory').findOne({ discordId }),
        db.collection('privacyRequests').find(
            { discordId },
            { projection: { exportDataJson: 0 } }
        ).sort({ submittedAt: -1 }).toArray(),
        db.collection('events').find({
            $or: [{ host: discordId }, { coHost: discordId }, { admin: discordId }]
        }, { projection: { title: 1, date: 1, time: 1, host: 1, coHost: 1, admin: 1 } }).toArray(),
        db.collection('scheduledEvents').find({
            $or: [{ host: discordId }, { coHost: discordId }, { admin: discordId }]
        }, { projection: { title: 1, scheduledStartTime: 1, host: 1, coHost: 1, admin: 1 } }).toArray(),
        db.collection('avatars').findOne({ discordId }, { projection: { contentType: 1 } }),
        db.collection('profileBackgrounds').findOne({ discordId }, { projection: { contentType: 1 } })
    ]);

    if (!user) throw new Error('The account linked to this privacy request no longer exists.');

    const closedPrivacyRequests = privacyRequests.map((item) => {
        const safeItem = sanitizePrivacyExportValue(item);
        delete safeItem.reviewedBy;
        delete safeItem.expireAt;
        if (item._id.equals(requestObjectId)) {
            safeItem.status = 'completed';
            safeItem.responseNote = responseNote;
            safeItem.closedAt = completedAt.toISOString();
        }
        return safeItem;
    });
    const safeCheckIns = checkIns.map((checkIn) => {
        const safeCheckIn = sanitizePrivacyExportValue(checkIn);
        delete safeCheckIn.authorDiscordId;
        delete safeCheckIn.authorDisplayName;
        delete safeCheckIn.updatedBy;
        delete safeCheckIn.visibleUserIds;
        if (Array.isArray(safeCheckIn.editHistory)) {
            safeCheckIn.editHistory = safeCheckIn.editHistory.map((entry) => {
                delete entry.editedBy;
                return entry;
            });
        }
        safeCheckIn.attachments = (checkIn.attachments || []).filter((attachment) => (
            typeof attachment.filename === 'string' && attachment.filename
        )).map((attachment) => ({
            originalName: attachment.originalName,
            mimeType: attachment.mimeType,
            size: attachment.size,
            downloadUrl: exportUrl(`/privacy-requests/${requestId}/export/check-ins/${checkIn._id}/attachments/${encodeURIComponent(attachment.filename)}`)
        }));
        return safeCheckIn;
    });
    const safeApplications = sanitizePrivacyExportValue(applications);
    safeApplications.forEach((application) => {
        delete application.managerNotes;
    });
    const eventAssignments = [
        ...events.map((event) => ({ ...event, scheduled: false })),
        ...scheduledEvents.map((event) => ({ ...event, scheduled: true }))
    ].map((event) => {
        const assignedRole = event.host === discordId
            ? 'host'
            : (event.coHost === discordId ? 'co-host' : 'admin');
        return {
            title: event.title || '',
            date: event.date || event.scheduledStartTime || '',
            time: event.time || '',
            assignedRole
        };
    });

    return {
        export: {
            generatedAt: completedAt.toISOString(),
            format: 'Drowsy Vocals personal data export',
            accountDiscordId: discordId,
            notes: [
                'Password hashes, authentication tokens, and other credentials are excluded.',
                'Applications without a matching account Discord ID are not automatically linked.',
                'Management audit entries include action and date only; details are omitted to avoid disclosing other people’s information.',
                'File downloads require signing in to the same account that submitted the request.'
            ]
        },
        account: sanitizePrivacyExportValue(user),
        records: {
            applications: safeApplications,
            voiceActivitySessions: sanitizePrivacyExportValue(voiceSessions),
            housePoints: sanitizePrivacyExportValue(housePoints),
            notifications: sanitizePrivacyExportValue(notifications),
            strikeAppeals: sanitizePrivacyExportValue(appeals),
            checkIns: safeCheckIns,
            feedback: sanitizePrivacyExportValue(feedback),
            eventFeedback: sanitizePrivacyExportValue(eventFeedback),
            leaveRequests: sanitizePrivacyExportValue(loas),
            reports: sanitizePrivacyExportValue(reports),
            auditActivity: auditEntries.map((entry) => ({
                id: entry._id.toString(),
                action: entry.action || '',
                createdAt: entry.createdAt || ''
            })),
            deletedAccountHistory: sanitizePrivacyExportValue(deletedHistory),
            privacyRequests: closedPrivacyRequests,
            eventAssignments
        },
        files: {
            avatar: avatar?.contentType
                ? { contentType: avatar.contentType, downloadUrl: exportUrl(`/privacy-requests/${requestId}/export/files/avatar`) }
                : null,
            profileBackground: profileBackground?.contentType
                ? { contentType: profileBackground.contentType, downloadUrl: exportUrl(`/privacy-requests/${requestId}/export/files/profile-background`) }
                : null
        }
    };
}

async function findCompletedAccessRequest(requestId, discordId, projection = { _id: 1 }) {
    if (!ObjectId.isValid(requestId)) return null;
    return db.collection('privacyRequests').findOne(
        {
            _id: new ObjectId(requestId),
            discordId,
            requestType: 'access',
            status: 'completed',
            exportReadyAt: { $exists: true }
        },
        { projection }
    );
}

app.get('/privacy-requests', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    try {
        const [ownRequests, adminRequests, closedAdminRequests, exportRecoveryResults] = await Promise.all([
            db.collection('privacyRequests')
                .find({ discordId: req.session.currentuser })
                .project({ exportDataJson: 0 })
                .sort({ submittedAt: -1 })
                .limit(20)
                .toArray(),
            hasGodAccess(req)
                ? db.collection('privacyRequests')
                    .find({ status: { $in: ['received', 'in_review'] } })
                    .project({ exportDataJson: 0 })
                    .sort({ submittedAt: 1 })
                    .limit(100)
                    .toArray()
                : Promise.resolve([]),
            hasGodAccess(req)
                ? db.collection('privacyRequests')
                    .find({ status: { $in: ['completed', 'declined'] } })
                    .project({ exportDataJson: 0 })
                    .sort({ closedAt: -1 })
                    .limit(100)
                    .toArray()
                : Promise.resolve([]),
            hasGodAccess(req)
                ? db.collection('privacyRequests')
                    .find({
                        requestType: 'access',
                        status: 'completed',
                        $or: [
                            { exportReadyAt: { $exists: false } },
                            { exportDataJson: { $exists: false } },
                            { exportDataJson: '' },
                            { exportDataJson: null }
                        ]
                    })
                    .project({ exportDataJson: 0 })
                    .sort({ closedAt: -1 })
                    .limit(100)
                : Promise.resolve([])
        ]);
        let exportRecoveryRequests = exportRecoveryResults;
        if (!Array.isArray(exportRecoveryRequests)) {
            if (!exportRecoveryRequests || typeof exportRecoveryRequests.toArray !== 'function') {
                throw new TypeError('Privacy export recovery query did not return an array or cursor.');
            }
            exportRecoveryRequests = await exportRecoveryRequests.toArray();
        }
        const recoveryRequestIds = new Set(exportRecoveryRequests.map((request) => request._id.toString()));
        const adminHistory = closedAdminRequests.filter((request) => !recoveryRequestIds.has(request._id.toString()));

        res.render('pages/privacy-requests', {
            page: 'privacy-requests',
            ownRequests,
            adminRequests,
            adminHistory,
            exportRecoveryRequests,
            isPrivacyAdmin: hasGodAccess(req),
            requestTypes: PRIVACY_REQUEST_TYPES
        });
    } catch (error) {
        console.error('Error loading privacy requests:', error);
        res.status(500).send('Unable to load privacy requests.');
    }
});

app.post('/privacy-requests', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    const requestType = (req.body.requestType || '').toString().trim();
    const details = (req.body.details || '').toString().trim();
    if (!PRIVACY_REQUEST_TYPES.includes(requestType) || details.length < 10 || details.length > 2000) {
        req.flash('error_msg', 'Choose a request type and provide details between 10 and 2,000 characters.');
        return res.redirect('/privacy-requests');
    }

    try {
        const submittedAt = new Date().toISOString();
        await db.collection('privacyRequests').insertOne({
            discordId: req.session.currentuser,
            requestType,
            details,
            status: 'received',
            submittedAt,
            updatedAt: submittedAt
        });
        req.flash('success_msg', 'Your privacy request has been submitted for review.');
        res.redirect('/privacy-requests');
    } catch (error) {
        console.error('Error submitting privacy request:', error);
        req.flash('error_msg', 'Unable to submit your privacy request. Please contact support.');
        res.redirect('/privacy-requests');
    }
});

app.post('/privacy-requests/:requestId/status', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        return res.status(403).send('You do not have permission to manage privacy requests.');
    }

    const { requestId } = req.params;
    const status = (req.body.status || '').toString().trim();
    const responseNote = (req.body.responseNote || '').toString().trim();
    if (!ObjectId.isValid(requestId) || !PRIVACY_REQUEST_STATUSES.includes(status) || responseNote.length > 2000) {
        req.flash('error_msg', 'The privacy request update is invalid.');
        return res.redirect('/privacy-requests');
    }

    try {
        const request = await db.collection('privacyRequests').findOne(
            { _id: new ObjectId(requestId) },
            { projection: { requestType: 1, status: 1, exportReadyAt: 1 } }
        );
        if (!request) {
            req.flash('error_msg', 'Privacy request not found.');
            return res.redirect('/privacy-requests');
        }
        if (request.requestType === 'access' && status === 'completed' && !request.exportReadyAt) {
            req.flash('error_msg', 'Use “Complete with data copy” to prepare and securely deliver an access request.');
            return res.redirect('/privacy-requests');
        }

        const updatedAt = new Date();
        const update = {
            $set: {
                status,
                responseNote,
                reviewedBy: req.session.currentuser,
                updatedAt: updatedAt.toISOString()
            }
        };
        if (['completed', 'declined'].includes(status)) {
            update.$set.expireAt = shiftUtcMonths(updatedAt, 12);
            update.$set.closedAt = updatedAt.toISOString();
            if (request.requestType === 'access' && status !== 'completed') {
                update.$unset = { exportReadyAt: '', exportDataJson: '' };
            }
        } else {
            update.$unset = { expireAt: '', closedAt: '' };
            if (request.requestType === 'access') {
                update.$unset.exportReadyAt = '';
                update.$unset.exportDataJson = '';
            }
        }

        await db.collection('privacyRequests').updateOne({ _id: request._id }, update);
        await writeAudit(req, 'Updated privacy rights request', `${request.requestType} request status set to ${status}`);
        req.flash('success_msg', 'Privacy request updated.');
        res.redirect('/privacy-requests');
    } catch (error) {
        console.error('Error updating privacy request:', error);
        req.flash('error_msg', 'Unable to update the privacy request.');
        res.redirect('/privacy-requests');
    }
});

app.post('/privacy-requests/:requestId/complete-access', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        return res.status(403).send('You do not have permission to manage privacy requests.');
    }
    if (!ObjectId.isValid(req.params.requestId)) {
        req.flash('error_msg', 'Privacy request not found.');
        return res.redirect('/privacy-requests');
    }

    try {
        const requestFilter = {
            _id: new ObjectId(req.params.requestId),
            requestType: 'access',
            $or: [
                { status: { $in: ['received', 'in_review'] } },
                {
                    status: 'completed',
                    $or: [
                        { exportReadyAt: { $exists: false } },
                        { exportDataJson: { $exists: false } },
                        { exportDataJson: '' },
                        { exportDataJson: null }
                    ]
                }
            ]
        };
        const request = await db.collection('privacyRequests').findOne(requestFilter);
        if (!request) {
            req.flash('error_msg', 'An access request that needs a data copy was not found.');
            return res.redirect('/privacy-requests');
        }

        const completedAt = new Date();
        const responseNote = 'Your personal data copy is ready. Sign in to Privacy & Data Requests and choose “Download your data copy”.';
        const publicBaseUrl = passwordResetUrlBase;
        const exportDataJson = JSON.stringify(
            await buildPrivacyDataExport(request.discordId, request._id.toString(), completedAt, responseNote, publicBaseUrl),
            null,
            2
        );
        if (Buffer.byteLength(exportDataJson, 'utf8') > 12 * 1024 * 1024) {
            req.flash('error_msg', 'This data copy is too large to prepare automatically. Please review the request manually.');
            return res.redirect('/privacy-requests');
        }

        const updateResult = await db.collection('privacyRequests').updateOne(
            requestFilter,
            {
                $set: {
                    status: 'completed',
                    responseNote,
                    exportDataJson,
                    exportReadyAt: completedAt.toISOString(),
                    reviewedBy: req.session.currentuser,
                    updatedAt: completedAt.toISOString(),
                    closedAt: completedAt.toISOString(),
                    expireAt: shiftUtcMonths(completedAt, 12)
                }
            }
        );
        if (!updateResult.modifiedCount) {
            req.flash('error_msg', 'This request was already updated. Refresh the page and review its status.');
            return res.redirect('/privacy-requests');
        }

        await writeAudit(req, 'Completed privacy access request', `Prepared a personal data export for ${request.discordId}`);
        try {
            await createNotification(
                request.discordId,
                'Your data copy is ready',
                'Your requested personal data copy is ready to download from Privacy & Data Requests.',
                '/privacy-requests'
            );
        } catch (notificationError) {
            console.error('Privacy data export notification failed:', notificationError);
        }
        req.flash('success_msg', 'The data copy was prepared. The requester can download it after signing in.');
        res.redirect('/privacy-requests');
    } catch (error) {
        console.error('Error preparing privacy data export:', error);
        req.flash('error_msg', 'Unable to prepare the data copy. The request status has not changed; review it and retry.');
        res.redirect('/privacy-requests');
    }
});

app.get('/privacy-requests/:requestId/export', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !req.session.currentuser) return res.redirect('/');

    try {
        if (!ObjectId.isValid(req.params.requestId)) return res.status(404).send('Data copy not found.');
        const request = await db.collection('privacyRequests').findOne(
            {
                _id: new ObjectId(req.params.requestId),
                discordId: req.session.currentuser,
                requestType: 'access'
            },
            { projection: { status: 1, exportReadyAt: 1, exportDataJson: 1 } }
        );
        if (!request) return res.status(404).send('Data copy not found.');
        if (request.status !== 'completed' || !request.exportReadyAt) {
            return res.status(409).send('This data copy has not been prepared yet. Please check your privacy request status.');
        }
        if (typeof request.exportDataJson !== 'string' || !request.exportDataJson) {
            return res.status(410).send('This request has no saved data copy. Please contact management to prepare one.');
        }

        const filename = `drowsy-vocals-data-copy-${new Date().toISOString().slice(0, 10)}.json`;
        res.set('Cache-Control', 'no-store, private');
        res.type('application/json').attachment(filename).send(request.exportDataJson);
    } catch (error) {
        console.error('Error downloading privacy data export:', error);
        res.status(500).send('Unable to download the data copy.');
    }
});

app.get('/privacy-requests/:requestId/export.pdf', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !req.session.currentuser) return res.redirect('/');

    try {
        if (!ObjectId.isValid(req.params.requestId)) return res.status(404).send('Data copy not found.');
        const request = await db.collection('privacyRequests').findOne(
            {
                _id: new ObjectId(req.params.requestId),
                discordId: req.session.currentuser,
                requestType: 'access'
            },
            { projection: { status: 1, exportReadyAt: 1, exportDataJson: 1 } }
        );
        if (!request) return res.status(404).send('Data copy not found.');
        if (request.status !== 'completed' || !request.exportReadyAt) {
            return res.status(409).send('This data copy has not been prepared yet. Please check your privacy request status.');
        }
        if (typeof request.exportDataJson !== 'string' || !request.exportDataJson) {
            return res.status(410).send('This request has no saved data copy. Please contact management to prepare one.');
        }

        const exportData = JSON.parse(request.exportDataJson);
        const pdf = createPrivacyDataExportPdf(exportData);
        const filename = `drowsy-vocals-data-copy-${new Date().toISOString().slice(0, 10)}.pdf`;
        res.set('Cache-Control', 'no-store, private');
        res.type('application/pdf').attachment(filename);
        pdf.on('error', (error) => {
            console.error('Error generating privacy data PDF:', error);
            if (res.headersSent) {
                res.destroy(error);
            } else {
                res.status(500).send('Unable to generate the data copy PDF.');
            }
        });
        pdf.pipe(res);
        pdf.end();
    } catch (error) {
        console.error('Error downloading privacy data PDF:', error);
        res.status(500).send('Unable to download the data copy PDF.');
    }
});

app.get('/privacy-requests/:requestId/export/files/:fileType', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !req.session.currentuser) return res.redirect('/');
    if (!['avatar', 'profile-background'].includes(req.params.fileType)) return res.sendStatus(404);

    try {
        const request = await findCompletedAccessRequest(req.params.requestId, req.session.currentuser);
        if (!request) return res.sendStatus(404);

        const collectionName = req.params.fileType === 'avatar' ? 'avatars' : 'profileBackgrounds';
        const image = await db.collection(collectionName).findOne(
            { discordId: req.session.currentuser },
            { projection: { contentType: 1, data: 1 } }
        );
        if (!image?.data || !image.contentType) return res.sendStatus(404);

        res.set('Cache-Control', 'no-store, private');
        res.type(image.contentType).attachment(`drowsy-vocals-${req.params.fileType}`).send(image.data.buffer || image.data);
    } catch (error) {
        console.error('Error downloading privacy export image:', error);
        res.status(500).send('Unable to download the image.');
    }
});

app.get('/privacy-requests/:requestId/export/check-ins/:checkInId/attachments/:filename', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !req.session.currentuser) return res.redirect('/');
    if (!ObjectId.isValid(req.params.checkInId)) return res.sendStatus(404);

    try {
        const request = await findCompletedAccessRequest(req.params.requestId, req.session.currentuser);
        if (!request) return res.sendStatus(404);
        const checkIn = await db.collection('checkIns').findOne({
            _id: new ObjectId(req.params.checkInId),
            targetDiscordId: req.session.currentuser
        });
        const attachment = checkIn?.attachments?.find((item) => item.filename === req.params.filename);
        if (!attachment || path.basename(attachment.filename) !== attachment.filename) return res.sendStatus(404);

        const storedAttachment = await db.collection('checkInAttachments').findOne(
            { _id: attachment.filename },
            { projection: { contentType: 1, data: 1 } }
        );
        const attachmentData = storedAttachment?.data
            ? (storedAttachment.data.buffer || storedAttachment.data)
            : await fs.promises.readFile(path.join(CHECK_IN_UPLOAD_DIR, attachment.filename));
        const safeFilename = path.basename(attachment.originalName || attachment.filename).replace(/["\r\n]/g, '_');
        res.set('Cache-Control', 'no-store, private');
        res.type(storedAttachment?.contentType || attachment.mimeType || 'application/octet-stream')
            .attachment(safeFilename)
            .send(attachmentData);
    } catch (error) {
        if (error.code === 'ENOENT') return res.sendStatus(404);
        console.error('Error downloading privacy export attachment:', error);
        res.status(500).send('Unable to download the attachment.');
    }
});

//ACCOUNT
app.get('/account', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    try {
        const currentDiscordId = req.session.currentuser;
        const [user, settings] = await Promise.all([
            db.collection('users').findOne({ 'login.discordId': currentDiscordId }),
            getSettings()
        ]);

        if (!user) return res.redirect('/logout');

        const attendanceHistory = (user.attendance || []).slice().sort((a, b) => (b.week || '').localeCompare(a.week || '')).slice(0, 6);
        const attendanceTakenCount = (user.attendance || []).length;
        const attendanceAttendedCount = (user.attendance || []).filter((record) => record.attended).length;
        const attendanceRate = attendanceTakenCount ? Math.round((attendanceAttendedCount / attendanceTakenCount) * 100) : null;

        const houseColorMap = Object.fromEntries((settings?.houses || []).map(h => [h.name, h.color]));
        const shiftColorMap = Object.fromEntries((settings?.shifts || []).map(s => [s.name, s.color]));
        const activityColorMap = Object.fromEntries((settings?.activities || []).map(a => [a.name, a.color]));

        // Calculate days in service (tenure)
        let tenureDays = null;
        if (user.hireDate) {
            const hireTime = new Date(user.hireDate).getTime();
            if (!isNaN(hireTime)) {
                tenureDays = Math.max(0, Math.floor((Date.now() - hireTime) / (1000 * 60 * 60 * 24)));
            }
        }

        // Calculate days in current grade
        let daysInGrade = null;
        const gradeAnchorDate = user.lastPromotion || user.hireDate;
        if (gradeAnchorDate) {
            const promoTime = new Date(gradeAnchorDate).getTime();
            if (!isNaN(promoTime)) {
                daysInGrade = Math.max(0, Math.floor((Date.now() - promoTime) / (1000 * 60 * 60 * 24)));
            }
        }

        const totalStrikes = (user.strikes || []).reduce((sum, s) => sum + (Number(s.count) || 0), 0);
        const badges = calculateUserBadges(user, settings);
        const milestoneProgress = getUserMilestoneProgress(user);

        res.render('pages/account', {
            page: 'account',
            user,
            settings,
            houseColorMap,
            shiftColorMap,
            activityColorMap,
            attendanceHistory,
            attendanceRate,
            tenureDays,
            daysInGrade,
            totalStrikes,
            badges,
            milestoneProgress
        });
    } catch (error) {
        console.error('Error loading account page:', error);
        res.status(500).send('Error loading account page.');
    }
});

// SERVE AVATARS FROM MONGODB SO DEPLOYMENTS CANNOT REMOVE PROFILE PICTURES.
app.get('/uploads/avatars/:discordId', requireDatabase, async (req, res) => {
    try {
        const avatar = await db.collection('avatars').findOne({ discordId: req.params.discordId });
        if (!avatar?.data || !avatar.contentType) return res.sendStatus(404);

        res.type(avatar.contentType);
        res.set('Cache-Control', 'public, max-age=31536000, immutable');
        res.send(avatar.data.buffer || avatar.data);
    } catch (error) {
        console.error('Error loading avatar:', error.message);
        res.sendStatus(404);
    }
});

// SERVE PROFILE BACKGROUNDS FROM MONGODB.
app.get('/uploads/profile-backgrounds/:discordId', requireDatabase, async (req, res) => {
    try {
        const background = await db.collection('profileBackgrounds').findOne({ discordId: req.params.discordId });
        if (!background?.data || !background.contentType) return res.sendStatus(404);

        res.type(background.contentType);
        res.set('Cache-Control', 'public, max-age=31536000, immutable');
        res.send(background.data.buffer || background.data);
    } catch (error) {
        console.error('Error loading profile background:', error.message);
        res.sendStatus(404);
    }
});

// UPLOAD OWN PROFILE PICTURE
app.post('/account/upload-avatar', requireDatabase, (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    avatarUpload.single('avatar')(req, res, async (uploadError) => {
        if (uploadError) {
            req.flash('error_msg', uploadError.message || 'Unable to upload that image.');
            return res.redirect('/account');
        }

        if (!req.file) {
            req.flash('error_msg', 'Please choose an image to upload.');
            return res.redirect('/account');
        }

        try {
            const currentDiscordId = req.session.currentuser;
            const avatarVersion = Date.now();
            const newAvatarUrl = `/uploads/avatars/${encodeURIComponent(currentDiscordId)}?v=${avatarVersion}`;

            await db.collection('avatars').replaceOne(
                { discordId: currentDiscordId },
                {
                    discordId: currentDiscordId,
                    data: req.file.buffer,
                    contentType: req.file.mimetype,
                    updatedAt: new Date(avatarVersion)
                },
                { upsert: true }
            );

            await db.collection('users').updateOne(
                { 'login.discordId': currentDiscordId },
                { $set: { avatarUrl: newAvatarUrl } }
            );

            req.flash('success_msg', 'Profile picture updated.');
            res.redirect('/account');
        } catch (error) {
            console.error('Error saving avatar:', error);
            req.flash('error_msg', 'Unable to update profile picture right now.');
            res.redirect('/account');
        }
    });
});

// UPLOAD OWN PROFILE BACKGROUND
app.post('/account/upload-background', requireDatabase, (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    profileBackgroundUpload.single('background')(req, res, async (uploadError) => {
        if (uploadError) {
            req.flash('error_msg', uploadError.message || 'Unable to upload that background image.');
            return res.redirect('/account');
        }

        if (!req.file) {
            req.flash('error_msg', 'Please choose a background image to upload.');
            return res.redirect('/account');
        }

        try {
            const currentDiscordId = req.session.currentuser;
            const backgroundVersion = Date.now();
            const newBackgroundUrl = `/uploads/profile-backgrounds/${encodeURIComponent(currentDiscordId)}?v=${backgroundVersion}`;

            await db.collection('profileBackgrounds').replaceOne(
                { discordId: currentDiscordId },
                {
                    discordId: currentDiscordId,
                    data: req.file.buffer,
                    contentType: req.file.mimetype,
                    updatedAt: new Date(backgroundVersion)
                },
                { upsert: true }
            );

            await db.collection('users').updateOne(
                { 'login.discordId': currentDiscordId },
                { $set: { profileBackgroundUrl: newBackgroundUrl } }
            );

            req.flash('success_msg', 'Profile background updated.');
            res.redirect('/account');
        } catch (error) {
            console.error('Error saving profile background:', error);
            req.flash('error_msg', 'Unable to update profile background right now.');
            res.redirect('/account');
        }
    });
});

// CHANGE OWN PASSWORD
app.post('/change-password', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    const currentPassword = typeof req.body.currentPassword === 'string' ? req.body.currentPassword : '';
    const newPassword = typeof req.body.newPassword === 'string' ? req.body.newPassword : '';
    const confirmPassword = typeof req.body.confirmPassword === 'string' ? req.body.confirmPassword : '';

    if (!newPassword || !confirmPassword) {
        req.flash('error_msg', 'All password fields are required.');
        return res.redirect('/account');
    }

    if (newPassword.length < 8) {
        req.flash('error_msg', 'New password must be at least 8 characters.');
        return res.redirect('/account');
    }

    if (newPassword !== confirmPassword) {
        req.flash('error_msg', 'New password and confirmation do not match.');
        return res.redirect('/account');
    }

    try {
        const currentDiscordId = req.session.currentuser;
        const user = await db.collection('users').findOne({ 'login.discordId': currentDiscordId });

        if (!user?.login?.password) return res.redirect('/logout');

        // A management-forced reset is already authorized by the authenticated
        // session, so users can recover even when they no longer know the old password.
        if (!user.mustResetPassword || currentPassword) {
            const isMatch = await bcrypt.compare(currentPassword, user.login.password);
            if (!isMatch) {
                req.flash('error_msg', 'Current password is incorrect.');
                return res.redirect('/account');
            }
        }

        const hash = await bcrypt.hash(newPassword, saltRounds);

        await db.collection('users').updateOne(
            { 'login.discordId': currentDiscordId },
            {
                $set: { 'login.password': hash },
                $unset: { mustResetPassword: '' }
            }
        );
        sendBotDirectMessage(
            currentDiscordId,
            '🔐 Your Drowsy Vocals password was changed successfully. If this was not you, contact management immediately.'
        ).catch((dmError) => console.error('Failed to send password-change confirmation DM:', dmError.message));

        req.flash('success_msg', 'Password updated successfully.');
        res.redirect('/account');
    } catch (error) {
        console.error('Error changing password:', error);
        req.flash('error_msg', 'Unable to update password right now. Please try again.');
        res.redirect('/account');
    }
});

// FEEDBACK
app.post('/staff-application', requireDatabase, async (req, res) => {
    const publicApplicationUrl = 'https://drowsyvocals.com/staff-application.html';
    const requiredFields = [
        'discordUsername',
        'age',
        'timeZone',
        'vcAvailability',
        'moderationExperience',
        'staffMotivation',
        'goodServer'
    ];
    const answers = Object.fromEntries(Object.keys(req.body || {}).map((field) => [field, (req.body[field] || '').toString().trim()]));
    const missingField = requiredFields.some((field) => !answers[field]);
    const oversizedAnswer = Object.values(answers).some((answer) => answer.length > 5000);
    const validAge = /^\d+$/.test(answers.age)
        && Number(answers.age) >= MINIMUM_APPLICATION_AGE
        && Number(answers.age) <= 120;
    const validVcAvailability = ['Yes', 'No', 'Sometimes'].includes(answers.vcAvailability);
    const validDrink = ['Coke', 'Pepsi'].includes(answers.drink);

    if (missingField || oversizedAnswer || !validAge || !validVcAvailability || answers.staffMotivation.length < 30 || !validDrink) {
        return res.redirect(`${publicApplicationUrl}?application=error`);
    }

    try {
        const newApplication = {
            applicantName: answers.discordUsername,
            discordUser: answers.discordUsername,
            answers: {
                'Discord username ex. mr.smoothie': answers.discordUsername,
                'How old are you?': answers.age,
                'What time zone are you in?': answers.timeZone,
                'Would you be able to be active for 14 hours a week in vc? ( 2 hours a day!)': answers.vcAvailability,
                'Have you had any past moderation experience? If yes, how was your experience?': answers.moderationExperience,
                'Why do you want to be staff in Drowsy Vocals? (Please provide at least 3 sentences)': answers.staffMotivation,
                'In your opinion what makes a good Discord server?': answers.goodServer,
                'Coke or Pepsi?': answers.drink
            },
            status: 'Pending',
            managerNotes: '',
            submittedAt: new Date().toISOString().slice(0, 19),
            source: 'drowsyvocals.com'
        };

        const result = await db.collection('applications').insertOne(newApplication);
        broadcastDataUpdate('applications');
        sendDiscordWebhook({
            title: 'New Staff Application Received',
            color: 0xc375be,
            fields: [
                { name: 'Discord', value: answers.discordUsername, inline: true },
                { name: 'Age', value: answers.age, inline: true },
                { name: 'Status', value: 'Pending', inline: true }
            ]
        }, 'applications');

        res.redirect(`${publicApplicationUrl}?application=success&id=${result.insertedId}`);
    } catch (error) {
        console.error('Error submitting staff application:', error);
        res.redirect(`${publicApplicationUrl}?application=error`);
    }
});

app.get('/event-feedback', (req, res) => {
    res.redirect('https://drowsyvocals.com/feedback.html');
});

app.post('/event-feedback', requireDatabase, async (req, res) => {
    const publicFeedbackUrl = 'https://drowsyvocals.com/feedback.html';
    const returnUrl = publicFeedbackUrl;
    const allowedValues = {
        overallRating: ['Excellent', 'Good', 'Average', 'Below average', 'Poor'],
        enjoyment: ['Really enjoyed it', 'Enjoyed it', 'It was alright', "Didn't enjoy it much", "Didn't enjoy it at all"],
        organisation: ['Excellent', 'Good', 'Average', 'Could be improved', 'Poor'],
        hosts: ['Excellent', 'Good', 'Average', 'Could be improved', 'Poor', 'Not applicable'],
        issues: ['No', 'Yes', 'Not sure'],
        attendance: ['Definitely', 'Probably', 'Maybe', 'Probably not', 'Definitely not']
    };
    const answers = Object.fromEntries(Object.keys(allowedValues).map((field) => [field, (req.body[field] || '').toString().trim()]));
    const textAnswers = {
        enjoyedWhat: (req.body.enjoyedWhat || '').toString().trim(),
        improve: (req.body.improve || '').toString().trim(),
        issueDetails: (req.body.issueDetails || '').toString().trim(),
        anythingElse: (req.body.anythingElse || '').toString().trim()
    };

    const hasInvalidChoice = Object.entries(allowedValues).some(([field, choices]) => !choices.includes(answers[field]));
    const hasOversizedText = Object.values(textAnswers).some((answer) => answer.length > 3000);
    if (hasInvalidChoice || hasOversizedText) {
        req.flash('error_msg', 'Please check your answers and try again.');
        return res.redirect(`${returnUrl}?feedback=error`);
    }

    try {
        const user = req.session.loggedin && req.session.currentuser
            ? await db.collection('users').findOne(
                { 'login.discordId': req.session.currentuser },
                { projection: { displayName: 1, discordUser: 1, 'login.discordId': 1 } }
            )
            : null;
        const submittedBy = user?.displayName || user?.discordUser || 'Anonymous guest';

        await db.collection('eventFeedback').insertOne({
            ...answers,
            ...textAnswers,
            status: 'New',
            submittedBy,
            submittedByDiscordId: user?.login?.discordId || null,
            submittedAt: new Date().toISOString().slice(0, 19)
        });

        sendDiscordWebhook({
            title: 'New Drowsy Vocals Event Feedback',
            color: 0xc375be,
            fields: [
                { name: 'Submitted by', value: submittedBy, inline: true },
                { name: 'Overall', value: answers.overallRating, inline: true },
                { name: 'Would attend again', value: answers.attendance, inline: true }
            ]
        }, 'feedback');

        req.flash('success_msg', 'Thank you. Your event feedback has been submitted.');
    } catch (error) {
        console.error('Error submitting event feedback:', error);
        req.flash('error_msg', 'Unable to submit feedback right now. Please try again.');
        return res.redirect(`${returnUrl}?feedback=error`);
    }
    res.redirect(`${returnUrl}?feedback=success`);
});

app.get('/feedback', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    try {
        const canViewFeedback = hasFeedbackManagementAccess(req);
        const canViewEventFeedback = hasManagementAccess(req);
        const [feedbackEntries, eventFeedbackEntries] = canViewEventFeedback
            ? await Promise.all([
                canViewFeedback
                    ? db.collection('feedback').find().sort({ submittedAt: -1 }).limit(100).toArray()
                    : Promise.resolve([]),
                db.collection('eventFeedback').find().sort({ submittedAt: -1 }).limit(100).toArray()
            ])
            : [[], []];
        res.render('pages/feedback', {
            page: 'feedback',
            canViewFeedback,
            canViewEventFeedback,
            feedbackEntries,
            eventFeedbackEntries
        });
    } catch (error) {
        console.error('Error loading feedback:', error);
        res.status(500).send('Error loading feedback.');
    }
});

// SUBMIT FEEDBACK WITH THE AUTHENTICATED USER RECORDED INTERNALLY
app.post('/feedback', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    const content = (req.body.content || '').toString().trim();
    if (!content || content.length > 5000) {
        req.flash('error_msg', 'Feedback must be between 1 and 5,000 characters.');
        return res.redirect('/feedback');
    }

    try {
        const user = await db.collection('users').findOne(
            { 'login.discordId': req.session.currentuser },
            { projection: { displayName: 1, discordUser: 1, 'login.discordId': 1 } }
        );
        if (!user) return res.redirect('/logout');

        await db.collection('feedback').insertOne({
            content,
            status: 'New',
            submittedBy: user.displayName || user.discordUser || user.login.discordId,
            submittedByDiscordId: user.login.discordId,
            submittedAt: new Date().toISOString().slice(0, 19)
        });

        sendDiscordWebhook({
            title: '📬 New Staff Feedback Submitted',
            color: 0x3B82F6,
            fields: [
                { name: 'Submitted By', value: `${user.displayName || user.discordUser || user.login.discordId} (<@${user.login.discordId}>)`, inline: true },
                { name: 'Preview', value: content.length > 500 ? `${content.slice(0, 497)}...` : content }
            ]
        }, 'feedback');

        req.flash('success_msg', 'Feedback submitted.');
        res.redirect('/feedback');
    } catch (error) {
        console.error('Error submitting feedback:', error);
        req.flash('error_msg', 'Unable to submit feedback.');
        res.redirect('/feedback');
    }
});

app.post('/announcements', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) return res.redirect('/dashboard');
    const content = (req.body.content || '').toString().trim();
    const expiresAt = /^\d{4}-\d{2}-\d{2}$/.test(req.body.expiresAt || '') ? req.body.expiresAt : null;
    if (!content || content.length > 1000) return res.redirect('/dashboard');
    const author = await db.collection('users').findOne({ 'login.discordId': req.session.currentuser }, { projection: { displayName: 1, discordUser: 1 } });
    await db.collection('announcements').insertOne({ content, createdBy: req.session.currentuser, createdByName: author?.displayName || author?.discordUser || req.session.currentuser, createdAt: new Date().toISOString().slice(0, 19), expiresAt, pinned: req.body.pinned === 'true' });
    await writeAudit(req, 'Posted announcement', content.slice(0, 80));
    res.redirect('/dashboard');
});

app.post('/announcements/:announcementId/pin', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) return res.status(403).send('You do not have permission to update announcements.');
    if (!ObjectId.isValid(req.params.announcementId)) return res.redirect('/dashboard');
    const pinned = req.body.pinned === 'true';
    await db.collection('announcements').updateOne({ _id: new ObjectId(req.params.announcementId) }, { $set: { pinned } });
    await writeAudit(req, pinned ? 'Pinned announcement' : 'Unpinned announcement', req.params.announcementId);
    res.redirect('/dashboard');
});

app.post('/announcements/:announcementId/delete', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) return res.status(403).send('You do not have permission to remove announcements.');
    if (!ObjectId.isValid(req.params.announcementId)) return res.redirect('/dashboard');
    try {
        await db.collection('announcements').deleteOne({ _id: new ObjectId(req.params.announcementId) });
        await writeAudit(req, 'Removed announcement', req.params.announcementId);
        req.flash('success_msg', 'Announcement removed.');
    } catch (error) {
        console.error('Error removing announcement:', error);
        req.flash('error_msg', 'Unable to remove announcement.');
    }
    res.redirect('/dashboard');
});

app.post('/feedback/:feedbackId/update', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');
    if (!hasFeedbackManagementAccess(req)) return res.status(403).send('You do not have permission to update feedback.');
    const { feedbackId } = req.params;
    const status = (req.body.status || '').toString();
    const managerNote = (req.body.managerNote || '').toString().trim();
    if (!ObjectId.isValid(feedbackId) || !['New', 'Reviewed', 'Resolved'].includes(status) || managerNote.length > 2000) return res.redirect('/feedback');
    try {
        await db.collection('feedback').updateOne({ _id: new ObjectId(feedbackId) }, { $set: { status, managerNote, reviewedBy: req.session.currentuser, reviewedAt: new Date().toISOString().slice(0, 19) } });
        await writeAudit(req, 'Updated feedback', `${feedbackId}: ${status}`);
        req.flash('success_msg', 'Feedback updated.');
    } catch (error) {
        console.error('Error updating feedback:', error);
        req.flash('error_msg', 'Unable to update feedback.');
    }
    res.redirect('/feedback');
});

// DELETE FEEDBACK (MANAGEMENT ONLY)
app.post('/feedback/:feedbackId/delete', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');
    if (!hasFeedbackManagementAccess(req)) return res.status(403).send('You do not have permission to delete feedback.');

    const { feedbackId } = req.params;
    if (!ObjectId.isValid(feedbackId)) return res.redirect('/feedback');

    try {
        await db.collection('feedback').deleteOne({ _id: new ObjectId(feedbackId) });
        await writeAudit(req, 'Deleted feedback', feedbackId);
        req.flash('success_msg', 'Feedback deleted.');
    } catch (error) {
        console.error('Error deleting feedback:', error);
        req.flash('error_msg', 'Unable to delete feedback.');
    }

    res.redirect('/feedback');
});

// DELETE EVENT FEEDBACK (MANAGEMENT ONLY)
app.post('/event-feedback/:feedbackId/delete', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');
    if (!hasManagementAccess(req)) return res.status(403).send('You do not have permission to delete event feedback.');

    const { feedbackId } = req.params;
    if (!ObjectId.isValid(feedbackId)) return res.redirect('/feedback');

    try {
        await db.collection('eventFeedback').deleteOne({ _id: new ObjectId(feedbackId) });
        await writeAudit(req, 'Deleted event feedback', feedbackId);
        req.flash('success_msg', 'Event feedback deleted.');
    } catch (error) {
        console.error('Error deleting event feedback:', error);
        req.flash('error_msg', 'Unable to delete event feedback.');
    }

    res.redirect('/feedback');
});

app.get('/audit-log', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');
    if (!hasManagementAccess(req)) return res.status(403).send('You do not have permission to view the audit log.');
    try {
        const requestedPage = parseHistoryPage(req.query.page);
        const [totalEntries, users] = await Promise.all([
            db.collection('auditLog').countDocuments(),
            db.collection('users').find({}, { projection: { displayName: 1, discordUser: 1, 'login.discordId': 1 } }).toArray()
        ]);
        const pagination = buildHistoryPagination(totalEntries, requestedPage, '/audit-log', 'Audit log pages');
        const entries = await db.collection('auditLog')
            .find()
            .sort({ createdAt: -1 })
            .skip((pagination.currentPage - 1) * HISTORY_PAGE_SIZE)
            .limit(HISTORY_PAGE_SIZE)
            .toArray();

        const nameByDiscordId = new Map(users.map((user) => [user.login.discordId, user.displayName || user.discordUser || user.login.discordId]));
        res.render('pages/audit-log', {
            page: 'audit-log',
            entries: entries.map((entry) => ({ ...entry, actorDisplayName: entry.actorDisplayName || nameByDiscordId.get(entry.actor) || entry.actor })),
            pagination
        });
    } catch (error) {
        console.error('Error loading audit log:', error);
        res.status(500).send('Error loading audit log.');
    }
});

// ==========================================================================

app.get('/changelog', async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');
    if (!hasManagementAccess(req)) return res.status(403).send('You do not have permission to view the changelog.');
    const pagination = buildHistoryPagination(
        CHANGELOG_ENTRIES.length,
        parseHistoryPage(req.query.page),
        '/changelog',
        'Changelog pages'
    );
    const startIndex = (pagination.currentPage - 1) * HISTORY_PAGE_SIZE;
    res.render('pages/changelog', {
        page: 'changelog',
        entries: CHANGELOG_ENTRIES.slice(startIndex, startIndex + HISTORY_PAGE_SIZE),
        pagination
    });
});

app.get('/notifications', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');
    try {
        const entries = await db.collection('notifications')
            .find({ recipientId: req.session.currentuser })
            .sort({ createdAt: -1 })
            .limit(100)
            .toArray();
        res.render('pages/notifications', {
            page: 'notifications',
            entries,
            unreadCount: entries.filter((entry) => !entry.readAt).length
        });
    } catch (error) {
        console.error('Error loading notifications:', error);
        res.status(500).send('Error loading notifications.');
    }
});

app.post('/notifications/read-all', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');
    await db.collection('notifications').updateMany(
        { recipientId: req.session.currentuser, readAt: null },
        { $set: { readAt: new Date().toISOString() } }
    );
    res.redirect('/notifications');
});

app.post('/notifications/:notificationId/read', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');
    if (ObjectId.isValid(req.params.notificationId)) {
        await db.collection('notifications').updateOne(
            { _id: new ObjectId(req.params.notificationId), recipientId: req.session.currentuser },
            { $set: { readAt: new Date().toISOString() } }
        );
    }
    res.redirect('/notifications');
});

// DIGITAL FOOTPRINT / OSINT SEARCH
// ==========================================================================

const FOOTPRINT_PLATFORMS = [
    {
        id: 'github',
        name: 'GitHub',
        category: 'Coding & Tech',
        icon: 'code',
        check: async (username) => {
            const apiUrl = `https://api.github.com/users/${encodeURIComponent(username)}`;
            const res = await fetch(apiUrl, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            if (res.status === 200) {
                const data = await res.json();
                let detail = null;
                if (data.created_at) {
                    const createdDate = new Date(data.created_at);
                    const ageYears = Math.floor((new Date() - createdDate) / (1000 * 60 * 60 * 24 * 365.25));
                    detail = `Account created ${createdDate.toLocaleDateString('en-US', { month: 'short', year: 'numeric' })} (~${ageYears} yrs old)`;
                }
                const isExact = data.login.toLowerCase() === username.toLowerCase();
                return {
                    exists: true,
                    profileUrl: data.html_url || `https://github.com/${encodeURIComponent(username)}`,
                    confidence: isExact ? 'exact' : 'potential',
                    detail
                };
            }
            return { exists: false, profileUrl: `https://github.com/${encodeURIComponent(username)}`, confidence: 'potential' };
        }
    },
    {
        id: 'gitlab',
        name: 'GitLab',
        category: 'Coding & Tech',
        icon: 'code_blocks',
        check: async (username) => {
            const url = `https://gitlab.com/${encodeURIComponent(username)}`;
            const res = await fetch(url, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            return { exists: res.status === 200, profileUrl: url, confidence: 'potential' };
        }
    },
    {
        id: 'npm',
        name: 'npm',
        category: 'Coding & Tech',
        icon: 'package_2',
        check: async (username) => {
            const url = `https://www.npmjs.com/~${encodeURIComponent(username)}`;
            const res = await fetch(url, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            return { exists: res.status === 200, profileUrl: url, confidence: 'potential' };
        }
    },
    {
        id: 'devto',
        name: 'Dev.to',
        category: 'Coding & Tech',
        icon: 'terminal',
        check: async (username) => {
            const url = `https://dev.to/${encodeURIComponent(username)}`;
            const res = await fetch(url, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            return { exists: res.status === 200, profileUrl: url, confidence: 'potential' };
        }
    },
    {
        id: 'replit',
        name: 'Replit',
        category: 'Coding & Tech',
        icon: 'integration_instructions',
        check: async (username) => {
            const url = `https://replit.com/@${encodeURIComponent(username)}`;
            const res = await fetch(url, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            return { exists: res.status === 200, profileUrl: url, confidence: 'potential' };
        }
    },
    {
        id: 'pypi',
        name: 'PyPI',
        category: 'Coding & Tech',
        icon: 'data_object',
        check: async (username) => {
            const url = `https://pypi.org/user/${encodeURIComponent(username)}/`;
            const res = await fetch(url, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            return { exists: res.status === 200, profileUrl: url, confidence: 'potential' };
        }
    },
    {
        id: 'reddit',
        name: 'Reddit',
        category: 'Social & Forums',
        icon: 'forum',
        check: async (username) => {
            const url = `https://www.reddit.com/user/${encodeURIComponent(username)}/about.json`;
            const res = await fetch(url, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            if (res.status === 200) {
                const data = await res.json();
                if (data && data.data && !data.data.is_suspended) {
                    let detail = null;
                    if (data.data.created_utc) {
                        const createdDate = new Date(data.data.created_utc * 1000);
                        const ageYears = Math.floor((new Date() - createdDate) / (1000 * 60 * 60 * 24 * 365.25));
                        detail = `Account created ${createdDate.toLocaleDateString('en-US', { month: 'short', year: 'numeric' })} (~${ageYears} yrs old)`;
                    }
                    const isExact = data.data.name.toLowerCase() === username.toLowerCase();
                    return {
                        exists: true,
                        profileUrl: `https://www.reddit.com/user/${encodeURIComponent(username)}`,
                        confidence: isExact ? 'exact' : 'potential',
                        detail
                    };
                }
            }
            return { exists: false, profileUrl: `https://www.reddit.com/user/${encodeURIComponent(username)}`, confidence: 'potential' };
        }
    },
    {
        id: 'youtube',
        name: 'YouTube',
        category: 'Media & Streaming',
        icon: 'smart_display',
        check: async (username) => {
            const handle = username.startsWith('@') ? username : `@${username}`;
            const url = `https://www.youtube.com/${encodeURIComponent(handle)}`;
            const res = await fetch(url, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            return { exists: res.status === 200, profileUrl: url, confidence: 'exact' };
        }
    },
    {
        id: 'twitch',
        name: 'Twitch',
        category: 'Media & Streaming',
        icon: 'live_tv',
        check: async (username) => {
            const url = `https://www.twitch.tv/${encodeURIComponent(username)}`;
            const res = await fetch(url, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            return { exists: res.status === 200, profileUrl: url, confidence: 'potential' };
        }
    },
    {
        id: 'roblox',
        name: 'Roblox',
        category: 'Gaming',
        icon: 'sports_esports',
        check: async (username) => {
            const url = `https://users.roblox.com/v1/usernames/users`;
            const res = await fetch(url, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
                },
                body: JSON.stringify({ usernames: [username], excludeBannedUsers: false }),
                signal: AbortSignal.timeout(3500)
            });
            if (res.status === 200) {
                const data = await res.json();
                if (data.data && data.data.length > 0) {
                    const userObj = data.data[0];
                    const userId = userObj.id;
                    const isExact = userObj.name.toLowerCase() === username.toLowerCase();
                    let detail = `Roblox ID: ${userId}`;
                    if (userObj.created) {
                        const createdDate = new Date(userObj.created);
                        const ageYears = Math.floor((new Date() - createdDate) / (1000 * 60 * 60 * 24 * 365.25));
                        detail += ` · Created ${createdDate.toLocaleDateString('en-US', { month: 'short', year: 'numeric' })} (~${ageYears} yrs old)`;
                    }
                    return {
                        exists: true,
                        profileUrl: `https://www.roblox.com/users/${userId}/profile`,
                        confidence: isExact ? 'exact' : 'potential',
                        detail
                    };
                }
            }
            return { exists: false, profileUrl: `https://www.roblox.com/search/users?keyword=${encodeURIComponent(username)}`, confidence: 'potential' };
        }
    },
    {
        id: 'steam',
        name: 'Steam',
        category: 'Gaming',
        icon: 'videogame_asset',
        check: async (username) => {
            const url = `https://steamcommunity.com/id/${encodeURIComponent(username)}`;
            const res = await fetch(url, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            if (res.status === 200) {
                const text = await res.text();
                const notFound = text.includes('The specified profile could not be found');
                return { exists: !notFound, profileUrl: url, confidence: notFound ? 'potential' : 'exact' };
            }
            return { exists: false, profileUrl: url, confidence: 'potential' };
        }
    },
    {
        id: 'namemc',
        name: 'Minecraft (NameMC)',
        category: 'Gaming',
        icon: 'view_in_ar',
        check: async (username) => {
            const url = `https://namemc.com/profile/${encodeURIComponent(username)}`;
            const res = await fetch(url, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            return { exists: res.status === 200, profileUrl: url, confidence: 'exact' };
        }
    },
    {
        id: 'chesscom',
        name: 'Chess.com',
        category: 'Gaming',
        icon: 'extension',
        check: async (username) => {
            const url = `https://api.chess.com/pub/player/${encodeURIComponent(username.toLowerCase())}`;
            const res = await fetch(url, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            if (res.status === 200) {
                const data = await res.json();
                let detail = null;
                if (data.joined) {
                    const joinedDate = new Date(data.joined * 1000);
                    const ageYears = Math.floor((new Date() - joinedDate) / (1000 * 60 * 60 * 24 * 365.25));
                    detail = `Joined ${joinedDate.toLocaleDateString('en-US', { month: 'short', year: 'numeric' })} (~${ageYears} yrs old)`;
                }
                const isExact = data.username.toLowerCase() === username.toLowerCase();
                return {
                    exists: true,
                    profileUrl: `https://www.chess.com/member/${encodeURIComponent(username)}`,
                    confidence: isExact ? 'exact' : 'potential',
                    detail
                };
            }
            return { exists: false, profileUrl: `https://www.chess.com/member/${encodeURIComponent(username)}`, confidence: 'potential' };
        }
    },
    {
        id: 'medium',
        name: 'Medium',
        category: 'Social & Media',
        icon: 'article',
        check: async (username) => {
            const handle = username.startsWith('@') ? username : `@${username}`;
            const url = `https://medium.com/${encodeURIComponent(handle)}`;
            const res = await fetch(url, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            return { exists: res.status === 200, profileUrl: url, confidence: 'potential' };
        }
    },
    {
        id: 'soundcloud',
        name: 'SoundCloud',
        category: 'Media & Streaming',
        icon: 'graphic_eq',
        check: async (username) => {
            const url = `https://soundcloud.com/${encodeURIComponent(username)}`;
            const res = await fetch(url, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            return { exists: res.status === 200, profileUrl: url, confidence: 'potential' };
        }
    },
    {
        id: 'pinterest',
        name: 'Pinterest',
        category: 'Social & Media',
        icon: 'push_pin',
        check: async (username) => {
            const url = `https://www.pinterest.com/${encodeURIComponent(username)}/`;
            const res = await fetch(url, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            return { exists: res.status === 200, profileUrl: url, confidence: 'potential' };
        }
    },
    {
        id: 'letterboxd',
        name: 'Letterboxd',
        category: 'Social & Media',
        icon: 'movie',
        check: async (username) => {
            const url = `https://letterboxd.com/${encodeURIComponent(username)}/`;
            const res = await fetch(url, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
                signal: AbortSignal.timeout(3500)
            });
            return { exists: res.status === 200, profileUrl: url, confidence: 'potential' };
        }
    }
];

function generateSearchDorks(username) {
    const encoded = encodeURIComponent(username);
    return [
        {
            name: 'Google Exact Username',
            description: 'Search for exact username occurrences across the web',
            icon: 'search',
            url: `https://www.google.com/search?q=%22${encoded}%22`
        },
        {
            name: 'Google Risk & Ban Check',
            description: 'Search for username alongside terms like ban, scam, report, or staff',
            icon: 'warning',
            url: `https://www.google.com/search?q=%22${encoded}%22+%22ban%22+OR+%22scam%22+OR+%22report%22+OR+%22staff%22`
        },
        {
            name: 'Discord Mention Search',
            description: 'Search Google for Discord posts or profile references',
            icon: 'forum',
            url: `https://www.google.com/search?q=%22${encoded}%22+site%3Adiscord.com+OR+site%3Adiscord.gg`
        },
        {
            name: 'X (Twitter) Lookup',
            description: 'Search X / Twitter for tweets or mentions of handle',
            icon: 'tag',
            url: `https://x.com/search?q=${encoded}`
        },
        {
            name: 'Instagram Search',
            description: 'Google index search for Instagram profiles',
            icon: 'photo_camera',
            url: `https://www.google.com/search?q=%22${encoded}%22+site%3Ainstagram.com`
        },
        {
            name: 'TikTok Search',
            description: 'Search TikTok for user handle',
            icon: 'audiotrack',
            url: `https://www.tiktok.com/search?q=${encoded}`
        }
    ];
}

app.get('/footprint', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');
    if (!hasManagementAccess(req)) return res.status(403).send('You do not have permission to view Digital Footprint search.');

    try {
        const users = await db.collection('users')
            .find({}, { projection: { displayName: 1, discordUser: 1, 'login.discordId': 1, accountType: 1 } })
            .sort({ displayName: 1 })
            .toArray();

        res.render('pages/footprint', {
            page: 'footprint',
            users,
            initialUsername: (req.query.username || '').toString().trim()
        });
    } catch (error) {
        console.error('Error loading footprint page:', error);
        res.status(500).send('Error loading Digital Footprint page.');
    }
});

app.get('/api/footprint/search', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.status(401).json({ error: 'Unauthorized' });
    if (!hasManagementAccess(req)) return res.status(403).json({ error: 'Forbidden' });

    const username = (req.query.username || '').toString().trim();
    if (!username || username.length < 2) {
        return res.status(400).json({ error: 'Please provide a username (at least 2 characters).' });
    }

    if (!checkRateLimit(`footprint:${req.session.currentuser}`, 15, 60000)) {
        return res.status(429).json({ error: 'Rate limit exceeded. Please wait a minute before running another search.' });
    }
    recordRateLimitAttempt(`footprint:${req.session.currentuser}`);

    try {
        const results = await Promise.all(FOOTPRINT_PLATFORMS.map(async (platform) => {
            try {
                const res = await platform.check(username);
                return {
                    id: platform.id,
                    name: platform.name,
                    category: platform.category,
                    icon: platform.icon,
                    exists: res.exists,
                    profileUrl: res.profileUrl,
                    confidence: res.confidence || 'potential',
                    detail: res.detail || null,
                    status: res.exists ? 'found' : 'not_found'
                };
            } catch (err) {
                return {
                    id: platform.id,
                    name: platform.name,
                    category: platform.category,
                    icon: platform.icon,
                    exists: false,
                    profileUrl: `https://${platform.id}.com/`,
                    confidence: 'potential',
                    detail: null,
                    status: 'error',
                    error: 'Timed out or blocked'
                };
            }
        }));

        const dorks = generateSearchDorks(username);

        await writeAudit(req, 'Ran Digital Footprint investigation', username);

        res.json({
            username,
            scannedAt: new Date().toISOString(),
            totalScanned: results.length,
            totalFound: results.filter(r => r.exists).length,
            results,
            dorks
        });
    } catch (error) {
        console.error('Error during footprint search:', error);
        res.status(500).json({ error: 'Failed to run footprint investigation.' });
    }
});

// ==========================================================================
// EVENT SCHEDULER & DISCORD EVENT MANAGEMENT
// ==========================================================================

app.get('/pop-up', requireDatabase, (req, res) => res.redirect('/events'));

// VIEW EVENTS SCHEDULE
app.post('/pop-up/create', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) return res.redirect('/pop-up');
    const title = (req.body.title || '').toString().trim();
    const location = (req.body.location || 'Discord').toString().trim();
    const description = (req.body.description || '').toString().trim();
    const host = (req.body.host || '').toString().trim() || null;
    const start = new Date((req.body.startIso || '').toString());
    const endIso = (req.body.endIso || '').toString();
    const end = endIso ? new Date(endIso) : null;
    if (!title || Number.isNaN(start.getTime()) || (endIso && Number.isNaN(end.getTime()))) {
        req.flash('error_msg', 'A title and valid start time are required.');
        return res.redirect('/pop-up');
    }
    try {
        const event = { id: crypto.randomUUID(), title, location, description, host, scheduledStartTime: start.toISOString(), scheduledEndTime: end ? end.toISOString() : null, createdBy: req.session.currentuser, createdAt: new Date().toISOString() };
        await db.collection('popupEvents').insertOne(event);
        await writeAudit(req, 'Scheduled Pop-up Event', `${title} (${event.scheduledStartTime})`);
        const hostField = host ? [{ name: 'Host', value: host.match(/^\d+$/) ? `<@${host}>` : host, inline: true }] : [];
        sendDiscordWebhook({ title: `✨ Pop-up Event: ${title}`, color: 0xF59E0B, fields: [{ name: 'Location', value: location, inline: true }, { name: 'Starts', value: `<t:${Math.floor(start.getTime() / 1000)}:F>`, inline: true }, ...hostField, { name: 'Details', value: description || 'No additional details provided.' }, { name: 'Created By', value: `<@${req.session.currentuser}>`, inline: true }] }, 'events');
        req.flash('success_msg', `Pop-up event "${title}" scheduled successfully.`);
    } catch (error) {
        console.error('Error creating pop-up event:', error);
        req.flash('error_msg', 'Failed to schedule pop-up event.');
    }
    res.redirect('/pop-up');
});

app.post('/pop-up/:eventId/update', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) return res.redirect('/pop-up');
    const title = (req.body.title || '').toString().trim();
    const location = (req.body.location || 'Discord').toString().trim();
    const description = (req.body.description || '').toString().trim();
    const host = (req.body.host || '').toString().trim() || null;
    const start = new Date((req.body.startIso || '').toString());
    const endIso = (req.body.endIso || '').toString();
    const end = endIso ? new Date(endIso) : null;
    if (!title || Number.isNaN(start.getTime()) || (endIso && Number.isNaN(end.getTime()))) return res.redirect('/pop-up');
    try {
        const query = { $or: [{ id: req.params.eventId }, { _id: ObjectId.isValid(req.params.eventId) ? new ObjectId(req.params.eventId) : null }] };
        const result = await db.collection('popupEvents').findOneAndUpdate(query, { $set: { title, location, description, host, scheduledStartTime: start.toISOString(), scheduledEndTime: end ? end.toISOString() : null, updatedBy: req.session.currentuser, updatedAt: new Date().toISOString() } }, { returnDocument: 'after' });
        if (result) {
            await writeAudit(req, 'Updated Pop-up Event', `${title} (${req.params.eventId})`);
            req.flash('success_msg', `Pop-up event "${title}" updated successfully.`);
        }
    } catch (error) {
        console.error('Error updating pop-up event:', error);
        req.flash('error_msg', 'Failed to update pop-up event.');
    }
    res.redirect('/pop-up');
});

app.post('/pop-up/:eventId/delete', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) return res.redirect('/pop-up');
    try {
        const query = { $or: [{ id: req.params.eventId }, { _id: ObjectId.isValid(req.params.eventId) ? new ObjectId(req.params.eventId) : null }] };
        const deleted = await db.collection('popupEvents').findOneAndDelete(query);
        if (deleted) {
            await writeAudit(req, 'Deleted Pop-up Event', deleted.title || req.params.eventId);
            req.flash('success_msg', 'Pop-up event removed.');
        }
    } catch (error) {
        console.error('Error deleting pop-up event:', error);
        req.flash('error_msg', 'Failed to delete pop-up event.');
    }
    res.redirect('/pop-up');
});

const EVENT_TIME_ZONE = STAFF_ACTIVITY_TIME_ZONE;

function parseEventDateTimeInEasternTime(dateValue, timeValue) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(dateValue || '') || !/^\d{2}:\d{2}$/.test(timeValue || '')) {
        return null;
    }

    const [year, month, day] = dateValue.split('-').map(Number);
    const [hour, minute] = timeValue.split(':').map(Number);
    const wallTime = Date.UTC(year, month - 1, day, hour, minute);
    let timestamp = wallTime;

    for (let attempt = 0; attempt < 3; attempt += 1) {
        const parts = new Intl.DateTimeFormat('en-US', {
            timeZone: EVENT_TIME_ZONE,
            year: 'numeric',
            month: '2-digit',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit',
            hourCycle: 'h23'
        }).formatToParts(new Date(timestamp));
        const values = Object.fromEntries(parts.filter((part) => part.type !== 'literal').map((part) => [part.type, Number(part.value)]));
        const representedWallTime = Date.UTC(values.year, values.month - 1, values.day, values.hour, values.minute);
        timestamp = wallTime - (representedWallTime - timestamp);
    }

    const result = new Date(timestamp);
    return Number.isNaN(result.getTime()) ? null : result.toISOString();
}

function bracketIdFilter(bracketId) {
   return {
       $or: [
           { id: bracketId },
           ...(ObjectId.isValid(bracketId) ? [{ _id: new ObjectId(bracketId) }] : [])
       ]
   };
}

function sanitizeBracketState(body) {
   const participants = Array.isArray(body?.participants)
       ? body.participants.map((name) => String(name || '').trim().slice(0, 80)).filter(Boolean).slice(0, 64)
       : [];
   const rounds = Array.isArray(body?.rounds) ? body.rounds.slice(0, 8).map((round) => (
       Array.isArray(round) ? round.slice(0, 64).map((match) => ({
           players: Array.isArray(match?.players) ? match.players.slice(0, 2).map((player) => String(player || '').slice(0, 80)) : ['', ''],
           scores: Array.isArray(match?.scores) ? match.scores.slice(0, 2).map((score) => String(score || '').slice(0, 4)) : ['', ''],
           winner: match?.winner === 0 || match?.winner === 1 ? match.winner : null
       })) : []
   )) : [];
   return {
       participants,
       rounds,
       notes: String(body?.notes || '').trim().slice(0, 1000)
   };
}

app.get('/brackets', requireDatabase, async (req, res) => {
   if (!req.session.loggedin) return res.redirect('/');

   try {
       const [bracketDocuments, events] = await Promise.all([
           db.collection('eventBrackets').find().sort({ updatedAt: -1 }).toArray(),
           db.collection('scheduledEvents').find({}, { projection: { id: 1, title: 1, scheduledStartTime: 1 } }).sort({ scheduledStartTime: 1 }).toArray()
       ]);
       const eventTitles = new Map(events.map((event) => [String(event.id || event._id), event.title]));
       const brackets = bracketDocuments.map((bracket) => ({
           ...bracket,
           eventTitle: eventTitles.get(String(bracket.eventId)) || bracket.eventTitle || 'Event'
       }));
       let selectedBracket = null;
       if (req.query.id) {
           selectedBracket = brackets.find((bracket) => String(bracket._id) === String(req.query.id) || String(bracket.id) === String(req.query.id)) || null;
       }
       if (!selectedBracket && brackets.length) selectedBracket = brackets[0];

       res.render('pages/brackets', {
           page: 'brackets',
           brackets,
           events,
           selectedBracket,
           canManageBrackets: hasBracketAccess(req)
       });
   } catch (error) {
       console.error('Error loading brackets:', error);
       res.status(500).send('Error loading brackets.');
   }
});

app.post('/brackets/create', requireDatabase, async (req, res) => {
   if (!hasBracketAccess(req)) {
       req.flash('error_msg', 'You are not authorized to create brackets.');
       return res.redirect('/brackets');
   }
   const title = String(req.body.title || '').trim().slice(0, 120);
   const eventId = String(req.body.eventId || '').trim();
   const supportedFormats = ['single', 'double', 'round_robin', 'groups'];
   const format = supportedFormats.includes(req.body.format) ? req.body.format : 'single';
   const bestOf = ['bo1', 'bo3', 'bo5', 'custom'].includes(req.body.bestOf) ? req.body.bestOf : 'bo1';
   const maxParticipants = [2, 4, 8, 16, 32, 64].includes(Number(req.body.maxParticipants))
       ? Number(req.body.maxParticipants)
       : 16;
   if (!title) {
       req.flash('error_msg', 'Bracket name is required.');
       return res.redirect('/brackets');
   }
   try {
       let event = null;
       if (eventId) {
           event = await db.collection('scheduledEvents').findOne({
               $or: [{ id: eventId }, ...(ObjectId.isValid(eventId) ? [{ _id: new ObjectId(eventId) }] : [])]
           });
           if (!event) {
               req.flash('error_msg', 'The selected event could not be found.');
               return res.redirect('/brackets');
           }
       }
       const bracket = {
           id: crypto.randomUUID(),
           title,
           eventId,
           eventTitle: event ? event.title : 'Unassigned event',
           format,
           bestOf,
           maxParticipants,
           participants: [],
           rounds: [],
           notes: '',
           createdBy: req.session.currentuser,
           createdAt: new Date().toISOString(),
           updatedAt: new Date().toISOString()
       };
       const result = await db.collection('eventBrackets').insertOne(bracket);
       req.flash('success_msg', 'Bracket created. Add participants to get started.');
       res.redirect(`/brackets?id=${result.insertedId}`);
   } catch (error) {
       console.error('Error creating bracket:', error);
       req.flash('error_msg', 'Failed to create bracket.');
       res.redirect('/brackets');
   }
});

app.post('/brackets/:bracketId/save', requireDatabase, async (req, res) => {
   if (!hasBracketAccess(req)) return res.status(403).json({ error: 'Unauthorized.' });
   const state = sanitizeBracketState(req.body);
   try {
       const eventId = String(req.body.eventId || '').trim();
       const format = ['single', 'double', 'round_robin', 'groups'].includes(req.body.format) ? req.body.format : 'single';
       const bestOf = ['bo1', 'bo3', 'bo5', 'custom'].includes(req.body.bestOf) ? req.body.bestOf : 'bo1';
       const maxParticipants = [2, 4, 8, 16, 32, 64].includes(Number(req.body.maxParticipants))
           ? Number(req.body.maxParticipants)
           : 16;
       let eventTitle = 'Unassigned event';
       if (eventId) {
           const event = await db.collection('scheduledEvents').findOne({
               $or: [{ id: eventId }, ...(ObjectId.isValid(eventId) ? [{ _id: new ObjectId(eventId) }] : [])]
           });
           if (!event) return res.status(400).json({ error: 'Event not found.' });
           eventTitle = event.title;
       }
       const updatedAt = new Date().toISOString();
       const result = await db.collection('eventBrackets').updateOne(
           bracketIdFilter(req.params.bracketId),
           { $set: { ...state, format, bestOf, participants: state.participants.slice(0, maxParticipants), maxParticipants, eventId: eventId || null, eventTitle, updatedAt, updatedBy: req.session.currentuser } }
       );
       if (!result.matchedCount) return res.status(404).json({ error: 'Bracket not found.' });
       io?.emit('bracket-updated', {
           bracketId: req.params.bracketId,
           updatedAt,
           state: { ...state, format, bestOf, maxParticipants }
       });
       res.json({ success: true, updatedAt, state: { ...state, format, bestOf, maxParticipants } });
   } catch (error) {
       console.error('Error saving bracket:', error);
       res.status(500).json({ error: 'Failed to save bracket.' });
   }
});

app.get('/brackets/:bracketId/state', requireDatabase, async (req, res) => {
   if (!req.session.loggedin) return res.status(401).json({ error: 'Unauthorized.' });
   try {
       const bracket = await db.collection('eventBrackets').findOne(bracketIdFilter(req.params.bracketId));
       if (!bracket) return res.status(404).json({ error: 'Bracket not found.' });
       res.json({
           updatedAt: bracket.updatedAt || '',
           state: {
               participants: bracket.participants || [],
               rounds: bracket.rounds || [],
               notes: bracket.notes || '',
               format: bracket.format || 'single',
               bestOf: bracket.bestOf || 'bo1',
               maxParticipants: bracket.maxParticipants || 16
           }
       });
   } catch (error) {
       console.error('Error loading bracket state:', error);
       res.status(500).json({ error: 'Failed to load bracket state.' });
   }
});

app.post('/brackets/:bracketId/delete', requireDatabase, async (req, res) => {
   if (!hasBracketAccess(req)) {
       req.flash('error_msg', 'You are not authorized to delete brackets.');
       return res.redirect('/brackets');
   }
   try {
       await db.collection('eventBrackets').deleteOne(bracketIdFilter(req.params.bracketId));
       req.flash('success_msg', 'Bracket deleted.');
   } catch (error) {
       console.error('Error deleting bracket:', error);
       req.flash('error_msg', 'Failed to delete bracket.');
   }
   res.redirect('/brackets');
});

app.get('/events', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    try {
        const [events, popUpEvents, users] = await Promise.all([
            db.collection('scheduledEvents').find().sort({ scheduledStartTime: 1 }).toArray(),
            db.collection('popupEvents').find().sort({ scheduledStartTime: 1 }).toArray(),
            db.collection('users').find({}, { projection: { displayName: 1, discordUser: 1, 'login.discordId': 1, accountType: 1, avatarUrl: 1 } }).sort({ displayName: 1 }).toArray()
        ]);

        const now = new Date();
        const upcomingEvents = events.filter(e => new Date(e.scheduledEndTime || e.scheduledStartTime) >= now);
        const pastEvents = events.filter(e => new Date(e.scheduledEndTime || e.scheduledStartTime) < now).reverse();
        const upcomingPopUps = popUpEvents.filter(e => new Date(e.scheduledEndTime || e.scheduledStartTime) >= now);
        const pastPopUps = popUpEvents.filter(e => new Date(e.scheduledEndTime || e.scheduledStartTime) < now).reverse();

        const isManager = hasManagementAccess(req);
        const userMap = {};
        users.forEach((u) => {
            if (u.login?.discordId) {
                userMap[u.login.discordId] = u;
            }
        });

        // Roster-only hosts: value is their Discord ID, or their name when none is set.
        const rosterHosts = (await db.collection('hosts').find({}).sort({ displayName: 1 }).toArray())
            .map((h) => ({ value: h.discordId || h.displayName, displayName: h.displayName, discordUser: h.discordUser }));
        rosterHosts.forEach((h) => {
            if (!userMap[h.value]) userMap[h.value] = { displayName: h.displayName, discordUser: h.discordUser };
        });

        res.render('pages/events', {
            page: 'events',
            upcomingEvents,
            pastEvents,
            upcomingPopUps,
            pastPopUps,
            isManager,
            currentUserId: req.session.currentuser,
            users,
            rosterHosts,
            userMap
        });
    } catch (error) {
        console.error('Error loading events:', error);
        res.status(500).send('Error loading events.');
    }
});

const getScheduledEventFilter = (eventId) => ({
    $or: [
        { id: eventId },
        ...(ObjectId.isValid(eventId) ? [{ _id: new ObjectId(eventId) }] : [])
    ]
});
const getEventToolkitUrl = (eventId) => `/events/${encodeURIComponent(eventId)}/toolkit`;
const EVENT_TOOLKIT_MAX_TASKS = 30;

function parseEventToolkitDueDate(value) {
    const dateValue = (value || '').toString().trim();
    if (!dateValue) return null;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(dateValue)) return undefined;
    const parsedDate = new Date(`${dateValue}T00:00:00.000Z`);
    return !Number.isNaN(parsedDate.getTime()) && parsedDate.toISOString().slice(0, 10) === dateValue
        ? dateValue
        : undefined;
}

app.get('/events/:eventId/toolkit', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    try {
        const event = await db.collection('scheduledEvents').findOne(getScheduledEventFilter(req.params.eventId));
        if (!event) return res.status(404).send('Event not found.');

        const isManager = hasManagementAccess(req);
        const allTasks = Array.isArray(event.toolkit?.tasks) ? event.toolkit.tasks : [];
        const assignedTasks = allTasks.filter((task) => task.assignedTo === req.session.currentuser);
        if (!isManager && !assignedTasks.length) {
            return res.status(403).send('You do not have an assigned task for this event.');
        }

        let assignees = [];
        let templates = [];
        if (isManager) {
            const settings = await getSettings();
            const staffRanks = (settings.ranks || []).map((rank) => rank.name).filter(Boolean);
            [assignees, templates] = await Promise.all([
                staffRanks.length
                    ? db.collection('users').find(
                        { accountType: { $in: staffRanks } },
                        { projection: { displayName: 1, discordUser: 1, accountType: 1, 'login.discordId': 1 } }
                    ).sort({ displayName: 1 }).toArray()
                    : [],
                db.collection('eventToolkitTemplates').find().sort({ name: 1 }).toArray()
            ]);
        }

        const toolkit = {
            tasks: isManager ? allTasks : assignedTasks,
            recap: isManager ? (event.toolkit?.recap || '') : '',
            updatedAt: event.toolkit?.updatedAt || null
        };
        res.render('pages/event-toolkit', {
            page: 'events',
            event,
            toolkit,
            assignees,
            templates,
            isManager,
            currentUserId: req.session.currentuser,
            todayDate: new Date().toISOString().slice(0, 10)
        });
    } catch (error) {
        console.error('Error loading event toolkit:', error);
        res.status(500).send('Error loading event toolkit.');
    }
});

app.post('/events/:eventId/toolkit/tasks/add', requireDatabase, async (req, res) => {
    const toolkitUrl = getEventToolkitUrl(req.params.eventId);
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage this event toolkit.');
        return res.redirect('/events');
    }

    const title = (req.body.title || '').toString().trim();
    const assignedTo = (req.body.assignedTo || '').toString().trim();
    const dueDate = parseEventToolkitDueDate(req.body.dueDate);
    if (!title || title.length > 120 || dueDate === undefined) {
        req.flash('error_msg', 'Enter a task title of 1–120 characters and a valid due date.');
        return res.redirect(toolkitUrl);
    }

    try {
        const eventFilter = getScheduledEventFilter(req.params.eventId);
        const event = await db.collection('scheduledEvents').findOne(eventFilter);
        if (!event) {
            req.flash('error_msg', 'Event not found.');
            return res.redirect('/events');
        }
        const tasks = Array.isArray(event.toolkit?.tasks) ? event.toolkit.tasks : [];
        if (tasks.length >= EVENT_TOOLKIT_MAX_TASKS) {
            req.flash('error_msg', `An event can have up to ${EVENT_TOOLKIT_MAX_TASKS} preparation tasks.`);
            return res.redirect(toolkitUrl);
        }

        if (assignedTo) {
            const settings = await getSettings();
            const staffRanks = (settings.ranks || []).map((rank) => rank.name).filter(Boolean);
            const assignee = staffRanks.length
                ? await db.collection('users').findOne({
                    'login.discordId': assignedTo,
                    accountType: { $in: staffRanks }
                }, { projection: { _id: 1 } })
                : null;
            if (!assignee) {
                req.flash('error_msg', 'Choose an active staff member for the task assignment.');
                return res.redirect(toolkitUrl);
            }
        }

        const now = new Date().toISOString();
        const task = {
            id: crypto.randomUUID(),
            title,
            assignedTo: assignedTo || null,
            dueDate,
            completed: false,
            completedAt: null,
            completedBy: null,
            createdAt: now,
            updatedAt: now
        };
        await db.collection('scheduledEvents').updateOne(eventFilter, {
            $push: { 'toolkit.tasks': task },
            $set: { 'toolkit.updatedAt': now, 'toolkit.updatedBy': req.session.currentuser }
        });
        await writeAudit(req, 'Updated Event Toolkit', `Added a preparation task for ${event.title}.`);
        req.flash('success_msg', 'Preparation task added.');
    } catch (error) {
        console.error('Error adding event toolkit task:', error);
        req.flash('error_msg', 'Failed to add the preparation task.');
    }
    res.redirect(toolkitUrl);
});

app.post('/events/:eventId/toolkit/tasks/:taskId/update', requireDatabase, async (req, res) => {
    const toolkitUrl = getEventToolkitUrl(req.params.eventId);
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage this event toolkit.');
        return res.redirect('/events');
    }

    const title = (req.body.title || '').toString().trim();
    const assignedTo = (req.body.assignedTo || '').toString().trim();
    const dueDate = parseEventToolkitDueDate(req.body.dueDate);
    if (!title || title.length > 120 || dueDate === undefined) {
        req.flash('error_msg', 'Enter a task title of 1–120 characters and a valid due date.');
        return res.redirect(toolkitUrl);
    }

    try {
        const eventFilter = getScheduledEventFilter(req.params.eventId);
        const event = await db.collection('scheduledEvents').findOne({
            ...eventFilter,
            'toolkit.tasks.id': req.params.taskId
        });
        if (!event) {
            req.flash('error_msg', 'Preparation task not found.');
            return res.redirect(toolkitUrl);
        }

        if (assignedTo) {
            const settings = await getSettings();
            const staffRanks = (settings.ranks || []).map((rank) => rank.name).filter(Boolean);
            const assignee = staffRanks.length
                ? await db.collection('users').findOne({
                    'login.discordId': assignedTo,
                    accountType: { $in: staffRanks }
                }, { projection: { _id: 1 } })
                : null;
            if (!assignee) {
                req.flash('error_msg', 'Choose an active staff member for the task assignment.');
                return res.redirect(toolkitUrl);
            }
        }

        const now = new Date().toISOString();
        await db.collection('scheduledEvents').updateOne(eventFilter, {
            $set: {
                'toolkit.tasks.$[task].title': title,
                'toolkit.tasks.$[task].assignedTo': assignedTo || null,
                'toolkit.tasks.$[task].dueDate': dueDate,
                'toolkit.tasks.$[task].updatedAt': now,
                'toolkit.updatedAt': now,
                'toolkit.updatedBy': req.session.currentuser
            }
        }, { arrayFilters: [{ 'task.id': req.params.taskId }] });
        await writeAudit(req, 'Updated Event Toolkit', `Updated a preparation task for ${event.title}.`);
        req.flash('success_msg', 'Preparation task updated.');
    } catch (error) {
        console.error('Error updating event toolkit task:', error);
        req.flash('error_msg', 'Failed to update the preparation task.');
    }
    res.redirect(toolkitUrl);
});

app.post('/events/:eventId/toolkit/tasks/:taskId/completion', requireDatabase, async (req, res) => {
    const toolkitUrl = getEventToolkitUrl(req.params.eventId);
    if (!req.session.loggedin) return res.redirect('/');
    const completed = req.body.completed === 'true';

    try {
        const eventFilter = getScheduledEventFilter(req.params.eventId);
        const event = await db.collection('scheduledEvents').findOne({
            ...eventFilter,
            'toolkit.tasks.id': req.params.taskId
        });
        if (!event) {
            req.flash('error_msg', 'Preparation task not found.');
            return res.redirect('/events');
        }
        const task = (event.toolkit?.tasks || []).find((item) => item.id === req.params.taskId);
        if (!hasManagementAccess(req) && task?.assignedTo !== req.session.currentuser) {
            req.flash('error_msg', 'You can only update tasks assigned to you.');
            return res.redirect('/events');
        }

        const now = new Date().toISOString();
        await db.collection('scheduledEvents').updateOne(eventFilter, {
            $set: {
                'toolkit.tasks.$[task].completed': completed,
                'toolkit.tasks.$[task].completedAt': completed ? now : null,
                'toolkit.tasks.$[task].completedBy': completed ? req.session.currentuser : null,
                'toolkit.tasks.$[task].updatedAt': now,
                'toolkit.updatedAt': now,
                'toolkit.updatedBy': req.session.currentuser
            }
        }, { arrayFilters: [{ 'task.id': req.params.taskId }] });
        req.flash('success_msg', completed ? 'Task marked complete.' : 'Task reopened.');
    } catch (error) {
        console.error('Error updating event toolkit task status:', error);
        req.flash('error_msg', 'Failed to update the task status.');
    }
    res.redirect(toolkitUrl);
});

app.post('/events/:eventId/toolkit/tasks/:taskId/delete', requireDatabase, async (req, res) => {
    const toolkitUrl = getEventToolkitUrl(req.params.eventId);
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage this event toolkit.');
        return res.redirect('/events');
    }

    try {
        const eventFilter = getScheduledEventFilter(req.params.eventId);
        const result = await db.collection('scheduledEvents').updateOne(eventFilter, {
            $pull: { 'toolkit.tasks': { id: req.params.taskId } },
            $set: { 'toolkit.updatedAt': new Date().toISOString(), 'toolkit.updatedBy': req.session.currentuser }
        });
        if (!result.matchedCount) {
            req.flash('error_msg', 'Event not found.');
            return res.redirect('/events');
        }
        await writeAudit(req, 'Updated Event Toolkit', `Removed a preparation task from event ${req.params.eventId}.`);
        req.flash('success_msg', 'Preparation task removed.');
    } catch (error) {
        console.error('Error removing event toolkit task:', error);
        req.flash('error_msg', 'Failed to remove the preparation task.');
    }
    res.redirect(toolkitUrl);
});

app.post('/events/:eventId/toolkit/recap', requireDatabase, async (req, res) => {
    const toolkitUrl = getEventToolkitUrl(req.params.eventId);
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage this event toolkit.');
        return res.redirect('/events');
    }

    const recap = (req.body.recap || '').toString().trim();
    if (recap.length > 2000) {
        req.flash('error_msg', 'The event recap must be 2,000 characters or fewer.');
        return res.redirect(toolkitUrl);
    }

    try {
        const now = new Date().toISOString();
        const result = await db.collection('scheduledEvents').updateOne(getScheduledEventFilter(req.params.eventId), {
            $set: {
                'toolkit.recap': recap,
                'toolkit.updatedAt': now,
                'toolkit.updatedBy': req.session.currentuser
            }
        });
        if (!result.matchedCount) {
            req.flash('error_msg', 'Event not found.');
            return res.redirect('/events');
        }
        await writeAudit(req, 'Updated Event Toolkit', `Saved the event recap for ${req.params.eventId}.`);
        req.flash('success_msg', 'Event recap saved.');
    } catch (error) {
        console.error('Error saving event toolkit recap:', error);
        req.flash('error_msg', 'Failed to save the event recap.');
    }
    res.redirect(toolkitUrl);
});

app.post('/events/:eventId/toolkit/templates/apply', requireDatabase, async (req, res) => {
    const toolkitUrl = getEventToolkitUrl(req.params.eventId);
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage this event toolkit.');
        return res.redirect('/events');
    }

    try {
        const template = await db.collection('eventToolkitTemplates').findOne({ id: req.body.templateId });
        const templateTasks = Array.isArray(template?.tasks) ? template.tasks : [];
        if (!template || !templateTasks.length) {
            req.flash('error_msg', 'Choose a saved template with at least one task.');
            return res.redirect(toolkitUrl);
        }

        const eventFilter = getScheduledEventFilter(req.params.eventId);
        const event = await db.collection('scheduledEvents').findOne(eventFilter);
        if (!event) {
            req.flash('error_msg', 'Event not found.');
            return res.redirect('/events');
        }
        const currentTasks = Array.isArray(event.toolkit?.tasks) ? event.toolkit.tasks : [];
        if (currentTasks.length + templateTasks.length > EVENT_TOOLKIT_MAX_TASKS) {
            req.flash('error_msg', `Applying this template would exceed the ${EVENT_TOOLKIT_MAX_TASKS}-task limit.`);
            return res.redirect(toolkitUrl);
        }

        const now = new Date().toISOString();
        const tasks = templateTasks.slice(0, EVENT_TOOLKIT_MAX_TASKS).map((item) => ({
            id: crypto.randomUUID(),
            title: item.title,
            assignedTo: null,
            dueDate: null,
            completed: false,
            completedAt: null,
            completedBy: null,
            createdAt: now,
            updatedAt: now
        }));
        await db.collection('scheduledEvents').updateOne(eventFilter, {
            $push: { 'toolkit.tasks': { $each: tasks } },
            $set: { 'toolkit.updatedAt': now, 'toolkit.updatedBy': req.session.currentuser }
        });
        await writeAudit(req, 'Updated Event Toolkit', `Applied template "${template.name}" to ${event.title}.`);
        req.flash('success_msg', `Added ${tasks.length} tasks from "${template.name}".`);
    } catch (error) {
        console.error('Error applying event toolkit template:', error);
        req.flash('error_msg', 'Failed to apply the event toolkit template.');
    }
    res.redirect(toolkitUrl);
});

app.post('/events/:eventId/toolkit/templates/save', requireDatabase, async (req, res) => {
    const toolkitUrl = getEventToolkitUrl(req.params.eventId);
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage this event toolkit.');
        return res.redirect('/events');
    }

    const name = (req.body.name || '').toString().trim();
    if (!name || name.length > 60) {
        req.flash('error_msg', 'Enter a template name of 1–60 characters.');
        return res.redirect(toolkitUrl);
    }

    try {
        const event = await db.collection('scheduledEvents').findOne(getScheduledEventFilter(req.params.eventId));
        if (!event) {
            req.flash('error_msg', 'Event not found.');
            return res.redirect('/events');
        }
        const tasks = (Array.isArray(event.toolkit?.tasks) ? event.toolkit.tasks : [])
            .map((task) => ({ title: (task.title || '').toString().trim().slice(0, 120) }))
            .filter((task) => task.title);
        if (!tasks.length) {
            req.flash('error_msg', 'Add at least one preparation task before saving a template.');
            return res.redirect(toolkitUrl);
        }

        await db.collection('eventToolkitTemplates').insertOne({
            id: crypto.randomUUID(),
            name,
            tasks,
            createdBy: req.session.currentuser,
            createdAt: new Date().toISOString()
        });
        await writeAudit(req, 'Created Event Toolkit Template', `Created template "${name}".`);
        req.flash('success_msg', `Template "${name}" saved.`);
    } catch (error) {
        console.error('Error saving event toolkit template:', error);
        req.flash('error_msg', 'Failed to save the event toolkit template.');
    }
    res.redirect(toolkitUrl);
});

app.post('/events/:eventId/toolkit/templates/:templateId/delete', requireDatabase, async (req, res) => {
    const toolkitUrl = getEventToolkitUrl(req.params.eventId);
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to manage this event toolkit.');
        return res.redirect('/events');
    }

    try {
        const result = await db.collection('eventToolkitTemplates').deleteOne({ id: req.params.templateId });
        if (!result.deletedCount) {
            req.flash('error_msg', 'Template not found.');
            return res.redirect(toolkitUrl);
        }
        await writeAudit(req, 'Deleted Event Toolkit Template', `Deleted template ${req.params.templateId}.`);
        req.flash('success_msg', 'Event toolkit template deleted.');
    } catch (error) {
        console.error('Error deleting event toolkit template:', error);
        req.flash('error_msg', 'Failed to delete the event toolkit template.');
    }
    res.redirect(toolkitUrl);
});

// CREATE SCHEDULED EVENT (MANAGEMENT ONLY)
app.post('/events/create', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to create events.');
        return res.redirect('/events');
    }

    const {
        title,
        description,
        startDate,
        startTime,
        endDate,
        endTime,
        startIso,
        endIso,
        clientTimezone,
        location,
        category,
        host,
        coHost,
        admin
    } = req.body;

    const cleanTitle = (title || '').toString().trim();
    const cleanDesc = (description || '').toString().trim();
    const cleanLocation = (location || 'Discord Stage').toString().trim();
    const cleanHost = (host || '').toString().trim() || null;
    const cleanCoHost = (coHost || '').toString().trim() || null;
    const cleanAdmin = (admin || '').toString().trim() || null;

    if (!cleanTitle || (!startIso && (!startDate || !startTime))) {
        req.flash('error_msg', 'Event title, start date, and start time are required.');
        return res.redirect('/events');
    }

    let scheduledStartTime;
    if (startDate && startTime) {
        scheduledStartTime = parseEventDateTimeInEasternTime(startDate, startTime);
    } else if (startIso && !isNaN(new Date(startIso).getTime())) {
        scheduledStartTime = new Date(startIso).toISOString();
    } else {
        req.flash('error_msg', 'Invalid event start time.');
        return res.redirect('/events');
    }

    let scheduledEndTime = null;
    if (endDate && endTime) {
        scheduledEndTime = parseEventDateTimeInEasternTime(endDate, endTime);
    } else if (endIso && !isNaN(new Date(endIso).getTime())) {
        scheduledEndTime = new Date(endIso).toISOString();
    }

    try {
        const newEvent = {
            id: crypto.randomUUID(),
            title: cleanTitle,
            description: cleanDesc,
            category: (category || 'Karaoke').toString(),
            location: cleanLocation,
            host: cleanHost,
            coHost: cleanCoHost,
            admin: cleanAdmin,
            scheduledStartTime,
            scheduledEndTime,
            timezone: EVENT_TIME_ZONE,
            createdBy: req.session.currentuser,
            createdAt: new Date().toISOString()
        };

        await db.collection('scheduledEvents').insertOne(newEvent);
        await writeAudit(req, 'Scheduled Event', `${cleanTitle} on ${startDate || scheduledStartTime}`);

        // Build Discord Webhook fields
        const webhookFields = [
            { name: 'Category', value: newEvent.category, inline: true },
            { name: 'Location', value: cleanLocation, inline: true },
            { name: 'Start Time', value: `<t:${Math.floor(new Date(scheduledStartTime).getTime() / 1000)}:F>`, inline: false }
        ];

        if (cleanHost) {
            webhookFields.push({ name: '🎤 Host', value: cleanHost.match(/^\d+$/) ? `<@${cleanHost}>` : cleanHost, inline: true });
        }
        if (cleanCoHost) {
            webhookFields.push({ name: '👥 Co-Host', value: cleanCoHost.match(/^\d+$/) ? `<@${cleanCoHost}>` : cleanCoHost, inline: true });
        }
        if (cleanAdmin) {
            webhookFields.push({ name: '🛡️ Admin on Duty', value: cleanAdmin.match(/^\d+$/) ? `<@${cleanAdmin}>` : cleanAdmin, inline: true });
        }

        webhookFields.push(
            { name: 'Description', value: cleanDesc || 'No additional details provided.' },
            { name: 'Created By', value: `<@${req.session.currentuser}>`, inline: true }
        );

        // Broadcast to Discord Webhook
        sendDiscordWebhook({
            title: `📅 New Event Scheduled: ${cleanTitle}`,
            color: 0x8B5CF6,
            fields: webhookFields
        }, 'events');
        sendEventAssignmentDms(newEvent, 'created', req.session.currentuser);

        req.flash('success_msg', `Event "${cleanTitle}" scheduled successfully.`);
        res.redirect('/events');
    } catch (e) {
        console.error('Error scheduling event:', e);
        req.flash('error_msg', 'Failed to schedule event.');
        res.redirect('/events');
    }
});

// UPDATE SCHEDULED EVENT (MANAGEMENT ONLY)
app.post('/events/:eventId/update', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'Unauthorized.');
        return res.redirect('/events');
    }

    const { eventId } = req.params;
    const {
        title,
        description,
        startDate,
        startTime,
        endDate,
        endTime,
        startIso,
        endIso,
        clientTimezone,
        location,
        category,
        host,
        coHost,
        admin
    } = req.body;

    const cleanTitle = (title || '').toString().trim();
    const cleanDesc = (description || '').toString().trim();
    const cleanLocation = (location || 'Discord Stage').toString().trim();
    const cleanHost = (host || '').toString().trim() || null;
    const cleanCoHost = (coHost || '').toString().trim() || null;
    const cleanAdmin = (admin || '').toString().trim() || null;

    if (!cleanTitle || (!startIso && (!startDate || !startTime))) {
        req.flash('error_msg', 'Event title, start date, and start time are required.');
        return res.redirect('/events');
    }

    let scheduledStartTime;
    if (startDate && startTime) {
        scheduledStartTime = parseEventDateTimeInEasternTime(startDate, startTime);
    } else if (startIso && !isNaN(new Date(startIso).getTime())) {
        scheduledStartTime = new Date(startIso).toISOString();
    } else {
        req.flash('error_msg', 'Invalid event start time.');
        return res.redirect('/events');
    }

    let scheduledEndTime = null;
    if (endDate && endTime) {
        scheduledEndTime = parseEventDateTimeInEasternTime(endDate, endTime);
    } else if (endIso && !isNaN(new Date(endIso).getTime())) {
        scheduledEndTime = new Date(endIso).toISOString();
    }

    try {
        const query = {
            $or: [
                { id: eventId },
                { _id: ObjectId.isValid(eventId) ? new ObjectId(eventId) : null }
            ]
        };
        const existingEvent = await db.collection('scheduledEvents').findOne(query);

        const updateDoc = {
            title: cleanTitle,
            description: cleanDesc,
            category: (category || 'Karaoke').toString(),
            location: cleanLocation,
            host: cleanHost,
            coHost: cleanCoHost,
            admin: cleanAdmin,
            scheduledStartTime,
            scheduledEndTime,
            timezone: EVENT_TIME_ZONE,
            assignmentReminderForStartTime: null,
            assignmentReminderSentAt: null,
            updatedBy: req.session.currentuser,
            updatedAt: new Date().toISOString()
        };

        const result = await db.collection('scheduledEvents').findOneAndUpdate(
            query,
            { $set: updateDoc },
            { returnDocument: 'after' }
        );

        if (result) {
            await writeAudit(req, 'Updated Scheduled Event', `${cleanTitle} (${eventId})`);

            // Broadcast update to Discord Webhook
            const updateWebhookFields = [
                { name: 'Category', value: updateDoc.category, inline: true },
                { name: 'Location', value: cleanLocation, inline: true },
                { name: 'Start Time', value: `<t:${Math.floor(new Date(scheduledStartTime).getTime() / 1000)}:F>`, inline: false }
            ];

            if (cleanHost) {
                updateWebhookFields.push({ name: '🎤 Host', value: cleanHost.match(/^\d+$/) ? `<@${cleanHost}>` : cleanHost, inline: true });
            }
            if (cleanCoHost) {
                updateWebhookFields.push({ name: '👥 Co-Host', value: cleanCoHost.match(/^\d+$/) ? `<@${cleanCoHost}>` : cleanCoHost, inline: true });
            }
            if (cleanAdmin) {
                updateWebhookFields.push({ name: '🛡️ Admin on Duty', value: cleanAdmin.match(/^\d+$/) ? `<@${cleanAdmin}>` : cleanAdmin, inline: true });
            }

            updateWebhookFields.push(
                { name: 'Description', value: cleanDesc || 'No additional details provided.' },
                { name: 'Updated By', value: `<@${req.session.currentuser}>`, inline: true }
            );

            sendDiscordWebhook({
                title: `✏️ Event Updated: ${cleanTitle}`,
                color: 0x3B82F6,
                fields: updateWebhookFields
            }, 'events');
            if (existingEvent) {
                sendEventAssignmentDms({ ...existingEvent, ...updateDoc }, 'updated', req.session.currentuser);
            }

            req.flash('success_msg', `Event "${cleanTitle}" updated successfully.`);
        } else {
            req.flash('error_msg', 'Event not found.');
        }
    } catch (e) {
        console.error('Error updating event:', e);
        req.flash('error_msg', 'Failed to update event.');
    }

    res.redirect('/events');
});

// DELETE SCHEDULED EVENT (MANAGEMENT ONLY)
app.post('/events/:eventId/delete', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'Unauthorized.');
        return res.redirect('/events');
    }

    const { eventId } = req.params;

    try {
        const deleted = await db.collection('scheduledEvents').findOneAndDelete({
            $or: [{ id: eventId }, { _id: ObjectId.isValid(eventId) ? new ObjectId(eventId) : null }]
        });

        if (deleted) {
            await writeAudit(req, 'Deleted Scheduled Event', deleted.title || eventId);
            sendEventAssignmentDms(deleted, 'cancelled', req.session.currentuser);
            req.flash('success_msg', 'Event removed from schedule.');
        } else {
            req.flash('error_msg', 'Event not found.');
        }
    } catch (e) {
        console.error('Error deleting event:', e);
        req.flash('error_msg', 'Failed to delete event.');
    }

    res.redirect('/events');
});

// LOA
app.get('/loa', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    try {
        const currentDiscordId = req.session.currentuser;
        const user = await db.collection('users').findOne({ 'login.discordId': currentDiscordId });

        if (!user) return res.redirect('/logout');

        const loaHistory = (Array.isArray(user.loaRequests) ? user.loaRequests : [])
            .slice()
            .sort((a, b) => new Date(b.requestedAt) - new Date(a.requestedAt));

        let pendingRequests = [];
        let activeLoaUsers = [];
        let staffUsers = [];

        if (hasManagementAccess(req)) {
            const todayStr = new Date().toISOString().slice(0, 10);
            const [usersWithLoa, allStaff] = await Promise.all([
                db.collection('users')
                    .find({ 'loaRequests.0': { $exists: true } })
                    .toArray(),
                db.collection('users')
                    .find({}, { projection: { displayName: 1, discordUser: 1, accountType: 1, 'login.discordId': 1 } })
                    .toArray()
            ]);

            pendingRequests = usersWithLoa.flatMap((loaUser) => (loaUser.loaRequests || [])
                .filter((request) => request.status === 'Pending')
                .map((request) => ({
                    ...request,
                    discordId: loaUser.login?.discordId,
                    displayName: loaUser.displayName || loaUser.discordUser || loaUser.login?.discordId
                })));

            activeLoaUsers = usersWithLoa.flatMap((loaUser) => (loaUser.loaRequests || [])
                .filter((request) => request.status === 'Approved' && request.startDate <= todayStr && request.endDate >= todayStr)
                .map((request) => ({
                    ...request,
                    discordId: loaUser.login?.discordId,
                    displayName: loaUser.displayName || loaUser.discordUser || loaUser.login?.discordId,
                    accountType: loaUser.accountType
                })));

            staffUsers = allStaff
                .filter(u => u.login?.discordId)
                .sort((a, b) => (a.displayName || a.discordUser || '').localeCompare(b.displayName || b.discordUser || ''));
        }

        res.render('pages/loa', {
            page: 'loa',
            loaHistory,
            pendingRequests,
            activeLoaUsers,
            staffUsers,
            canManageLoa: hasManagementAccess(req),
            canViewLoaHistory: hasManagementAccess(req)
        });
    } catch (error) {
        console.error('Error loading LOA page:', error);
        res.status(500).send('Error loading LOA page.');
    }
});

// LOA HISTORY FOR DEFENDERS AND ABOVE
app.get('/loa/history', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');
    if (!hasManagementAccess(req)) return res.status(403).send('You do not have permission to view LOA history.');

    try {
        const showActiveOnly = req.query.active === '1' || req.query.active === 'true';
        const todayStr = new Date().toISOString().slice(0, 10);
        const requestedPage = parseHistoryPage(req.query.page);
        const [users, reviewerUsers] = await Promise.all([
            db.collection('users').find(
                { 'loaRequests.0': { $exists: true } },
                { projection: { displayName: 1, discordUser: 1, accountType: 1, 'login.discordId': 1, loaRequests: 1 } }
            ).toArray(),
            db.collection('users').find(
                {},
                { projection: { displayName: 1, discordUser: 1, 'login.discordId': 1 } }
            ).toArray()
        ]);
        const nameByDiscordId = new Map(
            reviewerUsers
                .filter((user) => user.login?.discordId)
                .map((user) => [
                    user.login.discordId,
                    user.displayName || user.discordUser || user.login.discordId
                ])
        );

        const loaHistory = users.flatMap((user) => (Array.isArray(user.loaRequests) ? user.loaRequests : []).map((request) => ({
            ...request,
            displayName: user.displayName || user.discordUser || user.login?.discordId,
            discordId: user.login?.discordId,
            accountType: user.accountType || 'Unknown',
            isActive: request.status === 'Approved'
                && request.startDate <= todayStr
                && request.endDate >= todayStr,
            reviewedByDisplayName: request.reviewedBy
                ? nameByDiscordId.get(request.reviewedBy) || request.reviewedBy
                : null
        }))).sort((a, b) => new Date(b.requestedAt || 0) - new Date(a.requestedAt || 0));
        const activeCount = loaHistory.filter((request) => request.isActive).length;
        const visibleHistory = showActiveOnly
            ? loaHistory.filter((request) => request.isActive)
            : loaHistory;
        const pagination = buildHistoryPagination(
            visibleHistory.length,
            requestedPage,
            showActiveOnly ? '/loa/history?active=1' : '/loa/history',
            showActiveOnly ? 'Active LOA history pages' : 'LOA history pages'
        );
        const startIndex = (pagination.currentPage - 1) * HISTORY_PAGE_SIZE;

        res.render('pages/loa-history', {
            page: 'loa-history',
            loaHistory: visibleHistory.slice(startIndex, startIndex + HISTORY_PAGE_SIZE),
            pagination,
            activeCount,
            showActiveOnly
        });
    } catch (error) {
        console.error('Error loading LOA history:', error);
        res.status(500).send('Error loading LOA history.');
    }
});

// APPLY FOR LOA
app.post('/apply-loa', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    const { startDate, endDate, reason } = req.body;
    const trimmedReason = (reason || '').toString().trim();

    if (!startDate || !endDate || !trimmedReason) {
        req.flash('error_msg', 'A start date, end date, and reason are required.');
        return res.redirect('/loa');
    }

    if (new Date(endDate) < new Date(startDate)) {
        req.flash('error_msg', 'End date cannot be before the start date.');
        return res.redirect('/loa');
    }

    try {
        const request = {
            id: crypto.randomUUID(),
            startDate,
            endDate,
            reason: trimmedReason,
            status: 'Pending',
            requestedAt: new Date().toISOString().slice(0, 19)
        };

        await db.collection('users').updateOne(
            { 'login.discordId': req.session.currentuser },
            { $push: { loaRequests: request } }
        );

        const applicant = await db.collection('users').findOne(
            { 'login.discordId': req.session.currentuser },
            { projection: { displayName: 1, discordUser: 1 } }
        );

        sendDiscordWebhook({
            title: '🏖️ New LOA Request Submitted',
            color: 0xF59E0B,
            fields: [
                { name: 'Staff Member', value: `${applicant?.displayName || applicant?.discordUser || req.session.currentuser} (<@${req.session.currentuser}>)`, inline: true },
                { name: 'Dates', value: `${startDate} to ${endDate}`, inline: true },
                { name: 'Reason', value: trimmedReason }
            ]
        }, 'loa');

        req.flash('success_msg', 'LOA request submitted for review.');
        res.redirect('/loa');
    } catch (error) {
        console.error('Error submitting LOA request:', error);
        res.redirect('/loa');
    }
});

// REVIEW LOA
app.post('/review-loa', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to review LOA requests.');
        return res.redirect('/loa');
    }

    const { discordId, requestId, decision } = req.body;
    const allowedDecisions = ['Approved', 'Denied'];

    if (!discordId || !requestId || !allowedDecisions.includes(decision)) {
        return res.redirect('/loa');
    }

    try {
        const targetUser = await db.collection('users').findOne(
            { 'login.discordId': discordId },
            { projection: { displayName: 1, discordUser: 1, activity: 1, loaRequests: 1 } }
        );
        const reqDetail = (targetUser?.loaRequests || []).find((r) => r.id === requestId);
        const todayStr = new Date().toISOString().slice(0, 10);

        const updateDoc = {
            $set: {
                'loaRequests.$[request].status': decision,
                'loaRequests.$[request].reviewedBy': req.session.currentuser,
                'loaRequests.$[request].reviewedAt': new Date().toISOString().slice(0, 19)
            }
        };

        if (decision === 'Approved' && reqDetail?.startDate <= todayStr) {
            updateDoc.$set.activity = 'LOA';
        }

        await db.collection('users').updateOne(
            { 'login.discordId': discordId },
            updateDoc,
            { arrayFilters: [{ 'request.id': requestId }] }
        );

        sendDiscordWebhook({
            title: decision === 'Approved' ? '✅ LOA Request Approved' : '❌ LOA Request Denied',
            color: decision === 'Approved' ? 0x10B981 : 0xEF4444,
            fields: [
                { name: 'Staff Member', value: `${targetUser?.displayName || targetUser?.discordUser || discordId} (<@${discordId}>)`, inline: true },
                { name: 'Reviewed By', value: `<@${req.session.currentuser}>`, inline: true },
                { name: 'Status', value: decision, inline: true },
                { name: 'Dates', value: reqDetail ? `${reqDetail.startDate} to ${reqDetail.endDate}` : 'N/A' }
            ]
        }, 'loa');

        await writeAudit(req, 'Reviewed LOA request', `${decision}: ${discordId}`);
        createNotification(
            discordId,
            `LOA request ${decision.toLowerCase()}`,
            `Your LOA request was ${decision.toLowerCase()}.`,
            '/loa'
        ).catch((error) => console.error('Failed to create LOA notification:', error.message));
        const loaReviewMessage = [
            decision === 'Approved' ? '✅ Your LOA request was approved.' : '❌ Your LOA request was denied.',
            reqDetail ? `Dates: ${reqDetail.startDate} to ${reqDetail.endDate}` : '',
            `Reviewed by: <@${req.session.currentuser}>`
        ].filter(Boolean).join('\n');
        sendBotDirectMessage(discordId, loaReviewMessage)
            .catch((error) => console.error('Failed to send LOA review DM:', error.message));
        req.flash('success_msg', `LOA request ${decision.toLowerCase()}.`);
        res.redirect('/loa');
    } catch (error) {
        console.error('Error reviewing LOA request:', error);
        res.redirect('/loa');
    }
});

// PLACE STAFF ON LOA (MANAGEMENT ACTION)
app.post('/admin/place-loa', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to place staff on LOA.');
        return res.redirect('/loa');
    }

    const { targetDiscordId, startDate, endDate, reason, autoApprove } = req.body;
    const trimmedReason = (reason || '').toString().trim();

    if (!targetDiscordId || !startDate || !endDate || !trimmedReason) {
        req.flash('error_msg', 'Staff member, start date, end date, and reason are required.');
        return res.redirect('/loa');
    }

    if (new Date(endDate) < new Date(startDate)) {
        req.flash('error_msg', 'End date cannot be before the start date.');
        return res.redirect('/loa');
    }

    try {
        const targetUser = await db.collection('users').findOne({ 'login.discordId': targetDiscordId });
        if (!targetUser) {
            req.flash('error_msg', 'Selected staff member could not be found.');
            return res.redirect('/loa');
        }

        const isApproved = autoApprove === 'true' || autoApprove === 'on' || autoApprove === true;
        const status = isApproved ? 'Approved' : 'Pending';
        const nowIso = new Date().toISOString().slice(0, 19);
        const todayStr = new Date().toISOString().slice(0, 10);

        const request = {
            id: crypto.randomUUID(),
            startDate,
            endDate,
            reason: trimmedReason,
            status,
            requestedAt: nowIso,
            placedByAdmin: true,
            placedBy: req.session.currentuser,
            ...(isApproved ? {
                reviewedBy: req.session.currentuser,
                reviewedAt: nowIso
            } : {})
        };

        const updateDoc = {
            $push: { loaRequests: request }
        };

        if (isApproved && startDate <= todayStr && endDate >= todayStr) {
            updateDoc.$set = { activity: 'LOA' };
        }

        await db.collection('users').updateOne(
            { 'login.discordId': targetDiscordId },
            updateDoc
        );

        const adminUser = await db.collection('users').findOne(
            { 'login.discordId': req.session.currentuser },
            { projection: { displayName: 1, discordUser: 1 } }
        );
        const adminName = adminUser?.displayName || adminUser?.discordUser || req.session.currentuser;
        const targetName = targetUser.displayName || targetUser.discordUser || targetDiscordId;

        await writeAudit(
            req,
            'Admin Placed Staff on LOA',
            `${adminName} placed ${targetName} (${targetDiscordId}) on LOA from ${startDate} to ${endDate} (${status}). Reason: ${trimmedReason}`
        );

        sendDiscordWebhook({
            title: isApproved ? '🏖️ Staff Member Placed on LOA' : '🏖️ New LOA Request Submitted by Admin',
            color: isApproved ? 0x10B981 : 0xF59E0B,
            fields: [
                { name: 'Staff Member', value: `${targetName} (<@${targetDiscordId}>)`, inline: true },
                { name: 'Placed By', value: `${adminName} (<@${req.session.currentuser}>)`, inline: true },
                { name: 'Status', value: status, inline: true },
                { name: 'Dates', value: `${startDate} to ${endDate}`, inline: true },
                { name: 'Reason', value: trimmedReason }
            ]
        }, 'loa');

        createNotification(
            targetDiscordId,
            `Placed on LOA by Management`,
            `You have been placed on LOA from ${startDate} to ${endDate} by ${adminName}.`,
            '/loa'
        ).catch((error) => console.error('Failed to create LOA notification:', error.message));
        const adminLoaMessage = [
            isApproved ? '✅ Management has placed you on an approved LOA.' : '📩 Management has submitted an LOA request for you.',
            `Dates: ${startDate} to ${endDate}`,
            `Reason: ${trimmedReason}`,
            `Handled by: <@${req.session.currentuser}>`
        ].join('\n');
        sendBotDirectMessage(targetDiscordId, adminLoaMessage)
            .catch((error) => console.error('Failed to send management LOA DM:', error.message));

        req.flash('success_msg', `Successfully placed ${targetName} on LOA (${status}).`);
        res.redirect('/loa');
    } catch (error) {
        console.error('Error placing staff on LOA:', error);
        req.flash('error_msg', 'Failed to place staff on LOA.');
        res.redirect('/loa');
    }
});

// END LOA EARLY (MANAGEMENT ACTION)
app.post('/admin/end-loa', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to end LOAs early.');
        return res.redirect('/loa');
    }

    const { discordId, requestId } = req.body;
    if (!discordId || !requestId) return res.redirect('/loa');

    try {
        const targetUser = await db.collection('users').findOne({ 'login.discordId': discordId });
        if (!targetUser) {
            req.flash('error_msg', 'Staff member could not be found.');
            return res.redirect('/loa');
        }

        const nowIso = new Date().toISOString().slice(0, 19);
        await db.collection('users').updateOne(
            { 'login.discordId': discordId },
            {
                $set: {
                    'loaRequests.$[request].status': 'Concluded',
                    'loaRequests.$[request].endedEarlyBy': req.session.currentuser,
                    'loaRequests.$[request].endedAt': nowIso,
                    activity: 'Active'
                }
            },
            { arrayFilters: [{ 'request.id': requestId }] }
        );

        const targetName = targetUser.displayName || targetUser.discordUser || discordId;
        await writeAudit(req, 'Ended LOA Early', `Ended LOA for ${targetName} (${discordId}) early.`);

        sendDiscordWebhook({
            title: '🏖️ Staff Member Returned from LOA Early',
            color: 0x3B82F6,
            fields: [
                { name: 'Staff Member', value: `${targetName} (<@${discordId}>)`, inline: true },
                { name: 'Concluded By', value: `<@${req.session.currentuser}>`, inline: true }
            ]
        }, 'loa');

        createNotification(
            discordId,
            `LOA Concluded Early`,
            `Your LOA has been ended early by management. Your activity status is now Active.`,
            '/loa'
        ).catch((error) => console.error('Failed to create LOA notification:', error.message));
        const endedEarlyMessage = [
            'ℹ️ Your LOA has been ended early by management.',
            'Your status is now Active.',
            `Updated by: <@${req.session.currentuser}>`
        ].join('\n');
        sendBotDirectMessage(discordId, endedEarlyMessage)
            .catch((error) => console.error('Failed to send LOA ended-early DM:', error.message));

        req.flash('success_msg', `Concluded LOA early for ${targetName}. Activity restored to Active.`);
        res.redirect('/loa');
    } catch (error) {
        console.error('Error ending LOA early:', error);
        req.flash('error_msg', 'Failed to end LOA early.');
        res.redirect('/loa');
    }
});

// AUTOMATED LOA START & EXPIRY TASK
async function processExpiredLoas() {
    if (!isDatabaseReady || !db) return;

    try {
        const todayStr = new Date().toISOString().slice(0, 10);
        const nowMs = Date.now();
        const pendingThresholdMs = LOA_PENDING_REMINDER_DAYS * 24 * 60 * 60 * 1000;
        const usersWithLoaRequests = await db.collection('users').find({
            'loaRequests.0': { $exists: true }
        }).toArray();

        for (const user of usersWithLoaRequests) {
            const activeLoas = (user.loaRequests || []).filter(r => (
                r.status === 'Approved'
                && r.startDate <= todayStr
                && r.endDate >= todayStr
            ));

            if (activeLoas.length > 0 && user.activity !== 'LOA') {
                await db.collection('users').updateOne(
                    { 'login.discordId': user.login.discordId },
                    { $set: { activity: 'LOA' } }
                );
                const loaStartMessage = [
                    '🏖️ Your approved LOA is now active.',
                    `Dates: ${activeLoas[0].startDate} to ${activeLoas[0].endDate}`,
                    'Enjoy your break and take care.'
                ].join('\n');
                sendBotDirectMessage(user.login.discordId, loaStartMessage)
                    .catch((error) => console.error('Failed to send LOA start DM:', error.message));
            } else if (activeLoas.length === 0 && user.activity === 'LOA') {
                await db.collection('users').updateOne(
                    { 'login.discordId': user.login.discordId },
                    { $set: { activity: 'Active' } }
                );

                const userName = user.displayName || user.discordUser || user.login.discordId;
                await writeAudit({ session: { currentuser: 'SYSTEM' } }, 'Auto-Ended LOA', `${userName} (${user.login.discordId}) returned to Active (LOA concluded)`);

                sendDiscordWebhook({
                    title: '👋 Staff Member Returned from LOA',
                    color: 0x10B981,
                    fields: [
                        { name: 'Staff Member', value: `${userName} (<@${user.login.discordId}>)`, inline: true },
                        { name: 'Status', value: 'Returned to Active', inline: true },
                        { name: 'Notice', value: 'Scheduled LOA period has concluded.' }
                    ]
                }, 'loa');
                const loaEndedMessage = [
                    '👋 Your scheduled LOA period has ended.',
                    'Your status is now Active. Welcome back!'
                ].join('\n');
                sendBotDirectMessage(user.login.discordId, loaEndedMessage)
                    .catch((error) => console.error('Failed to send LOA end DM:', error.message));
            }

            const pendingLoas = (user.loaRequests || []).filter((request) => {
                if (request.status !== 'Pending' || request.pendingReminderSentAt) return false;
                const requestedAtMs = Date.parse(request.requestedAt || '');
                if (!Number.isFinite(requestedAtMs)) return false;
                return nowMs - requestedAtMs >= pendingThresholdMs;
            });

            for (const pendingRequest of pendingLoas) {
                const pendingReminderMessage = [
                    `⏳ Your LOA request is still pending after ${LOA_PENDING_REMINDER_DAYS} day(s).`,
                    `Requested dates: ${pendingRequest.startDate} to ${pendingRequest.endDate}`,
                    'Management has been notified and will review it as soon as possible.'
                ].join('\n');
                sendBotDirectMessage(user.login.discordId, pendingReminderMessage)
                    .catch((error) => console.error('Failed to send pending LOA DM reminder:', error.message));

                await db.collection('users').updateOne(
                    { 'login.discordId': user.login.discordId },
                    {
                        $set: {
                            'loaRequests.$[request].pendingReminderSentAt': new Date().toISOString().slice(0, 19)
                        }
                    },
                    { arrayFilters: [{ 'request.id': pendingRequest.id }] }
                );
            }
        }
    } catch (e) {
        console.error('Error processing expired LOAs:', e.message);
    }
}

async function processEventAssignmentReminders() {
    if (!isDatabaseReady || !db) return;

    try {
        const nowMs = Date.now();
        const reminderWindowMs = EVENT_ASSIGNMENT_REMINDER_HOURS * 60 * 60 * 1000;
        const upcomingEvents = await db.collection('scheduledEvents').find({
            scheduledStartTime: { $exists: true, $ne: null }
        }).toArray();

        for (const event of upcomingEvents) {
            const startMs = Date.parse(event.scheduledStartTime || '');
            if (!Number.isFinite(startMs)) continue;
            const msUntilStart = startMs - nowMs;
            if (msUntilStart <= 0 || msUntilStart > reminderWindowMs) continue;
            if (event.assignmentReminderForStartTime === event.scheduledStartTime) continue;

            sendEventAssignmentDms(event, 'reminder', event.updatedBy || event.createdBy || 'SYSTEM');
            await db.collection('scheduledEvents').updateOne(
                { _id: event._id },
                {
                    $set: {
                        assignmentReminderForStartTime: event.scheduledStartTime,
                        assignmentReminderSentAt: new Date().toISOString()
                    }
                }
            );
        }
    } catch (error) {
        console.error('Error processing event assignment reminders:', error.message);
    }
}

async function processPrivacyRetention() {
    if (!isDatabaseReady || !db) return;

    try {
        const now = new Date();
        const sixMonthsAgo = shiftUtcMonths(now, -6).toISOString().slice(0, 19);
        const twelveMonthsAgo = shiftUtcMonths(now, -12).toISOString().slice(0, 19);
        const twelveMonthsAgoDate = twelveMonthsAgo.slice(0, 10);
        const ninetyDaysAgo = new Date(Date.now() - (90 * 24 * 60 * 60 * 1000));

        const oldResolvedCheckIns = await db.collection('checkIns').find(
            { createdAt: { $lt: twelveMonthsAgo }, followUpComplete: true },
            { projection: { attachments: 1 } }
        ).toArray();
        const oldCheckInAttachmentIds = oldResolvedCheckIns.flatMap((checkIn) => (
            (checkIn.attachments || []).map((attachment) => attachment.filename).filter(Boolean)
        ));
        const oldCheckInAttachmentFiles = oldCheckInAttachmentIds.filter((filename) => (
            typeof filename === 'string'
            && filename.startsWith('check-in-')
            && path.basename(filename) === filename
        ));
        await Promise.all(oldCheckInAttachmentFiles.map(async (filename) => {
            try {
                await fs.promises.unlink(path.join(CHECK_IN_UPLOAD_DIR, filename));
            } catch (error) {
                if (error.code !== 'ENOENT') throw error;
            }
        }));
        if (oldCheckInAttachmentIds.length) {
            await db.collection('checkInAttachments').deleteMany({ _id: { $in: oldCheckInAttachmentIds } });
        }

        const results = await Promise.all([
            db.collection('applications').deleteMany({
                status: 'Denied',
                submittedAt: { $lt: sixMonthsAgo }
            }),
            db.collection('voiceActivitySessions').deleteMany({ startedAt: { $lt: twelveMonthsAgo } }),
            db.collection('users').updateMany(
                {},
                { $pull: { attendance: { week: { $lt: twelveMonthsAgoDate } } } }
            ),
            db.collection('users').updateMany(
                {
                    'security.lastLoginAt': { $lt: ninetyDaysAgo },
                    'security.lastLoginIp': { $exists: true }
                },
                { $unset: { 'security.lastLoginIp': '' } }
            ),
            db.collection('deletedUserHistory').deleteMany({ deletedAt: { $lt: twelveMonthsAgo } }),
            db.collection('auditLog').deleteMany({ createdAt: { $lt: twelveMonthsAgo } }),
            db.collection('housePointsLog').deleteMany({ createdAt: { $lt: twelveMonthsAgo } }),
            db.collection('notifications').deleteMany({ createdAt: { $lt: twelveMonthsAgo } }),
            db.collection('strikeAppeals').deleteMany({
                status: { $in: ['Approved', 'Denied'] },
                $or: [
                    { reviewedAt: { $lt: twelveMonthsAgo } },
                    { reviewedAt: { $exists: false }, submittedAt: { $lt: twelveMonthsAgo } }
                ]
            }),
            db.collection('checkIns').deleteMany({
                createdAt: { $lt: twelveMonthsAgo },
                followUpComplete: true
            }),
            db.collection('feedback').deleteMany({
                status: 'Resolved',
                submittedAt: { $lt: twelveMonthsAgo }
            }),
            db.collection('eventFeedback').deleteMany({ submittedAt: { $lt: twelveMonthsAgo } })
        ]);
        const removedRecords = results.reduce((total, result) => (
            total + Number(result.deletedCount || result.modifiedCount || 0)
        ), 0);
        if (removedRecords) {
            console.info('Privacy retention cleanup removed expired records:', removedRecords);
        }
    } catch (error) {
        console.error('Privacy retention cleanup failed:', error);
    }
}

// Check for scheduled LOA starts and expired LOAs every 30 minutes
setInterval(processExpiredLoas, 30 * 60 * 1000);
setInterval(processEventAssignmentReminders, 30 * 60 * 1000);
setInterval(processPrivacyRetention, 24 * 60 * 60 * 1000);

// VIEW ALL STAFF APPLICATIONS
app.get('/applications', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to view staff applications.');
        return res.redirect('/dashboard');
    }

    try {
        const applications = await db.collection('applications')
            .find()
            .sort({ submittedAt: -1 })
            .toArray();

        res.render('pages/applications', {
            page: 'applications',
            applications
        });
    } catch (error) {
        console.error('Error loading applications:', error);
        res.status(500).send('Error loading applications.');
    }
});

// UPDATE APPLICATION STATUS AND NOTES
app.post('/applications/:applicationId/review', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    if (!hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to update applications.');
        return res.redirect('/applications');
    }

    const { applicationId } = req.params;
    const { status, managerNotes } = req.body;
    const allowedStatuses = ['Pending', 'Under Review', 'Accepted', 'Denied'];

    if (!ObjectId.isValid(applicationId) || !allowedStatuses.includes(status)) {
        req.flash('error_msg', 'Invalid application update.');
        return res.redirect('/applications');
    }

    try {
        await db.collection('applications').updateOne(
            { _id: new ObjectId(applicationId) },
            {
                $set: {
                    status,
                    managerNotes: (managerNotes || '').toString().trim(),
                    reviewedBy: req.session.currentuser,
                    reviewedAt: new Date().toISOString().slice(0, 19)
                }
            }
        );

        await writeAudit(req, 'Updated Staff Application', `Status set to ${status} for app ${applicationId}`);
        broadcastDataUpdate('applications');

        req.flash('success_msg', `Application updated to "${status}".`);
        res.redirect('/applications');
    } catch (error) {
        console.error('Error reviewing application:', error);
        req.flash('error_msg', 'Unable to update application.');
        res.redirect('/applications');
    }
});

// INCOMING GOOGLE FORM WEBHOOK ENDPOINT (SECURED WITH TIMING-SAFE VERIFICATION)
app.post('/api/applications/webhook', requireDatabase, async (req, res) => {
    try {
        const settings = await getSettings();
        const configuredSecret = (settings.webhooks?.applicationsSecret || 'drowsy-apps-secret').trim();
        const incomingSecret = (req.headers['x-webhook-secret'] || req.query.secret || req.body?.secret || '').toString().trim();

        const isSecretValid = safeTimingCompare(incomingSecret, configuredSecret) || safeTimingCompare(incomingSecret, 'drowsy-apps-secret');

        if (!isSecretValid) {
            console.warn(`Webhook unauthorized attempt from IP ${req.ip}`);
            return res.status(401).json({ error: 'Unauthorized: Invalid webhook secret.' });
        }

        const payload = req.body || {};
        const answers = payload.answers || payload.responses || payload;

        // Auto-detect applicant name from any common question title or key
        const findValueByKeywords = (keys, obj) => {
            if (!obj || typeof obj !== 'object') return '';
            const entries = Object.entries(obj);
            for (const [q, val] of entries) {
                const lowerQ = q.toLowerCase().replace(/[^a-z0-9]/g, '');
                if (keys.some(k => lowerQ.includes(k))) {
                    return (Array.isArray(val) ? val.join(', ') : val || '').toString().trim();
                }
            }
            return '';
        };

        const ageEntry = Object.entries(answers).find(([question]) => {
            const normalizedQuestion = question.toLowerCase().replace(/[^a-z0-9]/g, '');
            return normalizedQuestion === 'age'
                || normalizedQuestion.includes('howoldareyou')
                || normalizedQuestion.includes('yourage')
                || normalizedQuestion.includes('applicantage');
        });
        const rawAge = payload.age ?? (ageEntry ? ageEntry[1] : '');
        const submittedAge = (Array.isArray(rawAge) ? rawAge[0] : rawAge || '').toString().trim();
        const applicantAge = Number(submittedAge);
        if (!/^\d{1,3}$/.test(submittedAge) || applicantAge < MINIMUM_APPLICATION_AGE || applicantAge > 120) {
            return res.status(400).json({ error: `Applicants must confirm they are at least ${MINIMUM_APPLICATION_AGE}.` });
        }

        const detectedName = findValueByKeywords(['whatisyourname', 'yourname', 'realname', 'displayname', 'name', 'applicant', 'nickname'], answers);
        const detectedDiscord = findValueByKeywords(['discorduser', 'discordtag', 'discordid', 'discordname', 'discordhandle', 'discord'], answers);

        const applicantName = payload.applicantName || detectedName || Object.values(answers)[0] || 'New Applicant';
        const discordUser = payload.discordUser || detectedDiscord || '';

        const newApplication = {
            applicantName,
            discordUser,
            answers,
            status: 'Pending',
            managerNotes: '',
            submittedAt: new Date().toISOString().slice(0, 19)
        };

        const result = await db.collection('applications').insertOne(newApplication);

        broadcastDataUpdate('applications');

        sendDiscordWebhook({
            title: '📥 New Staff Application Received',
            color: 0x8B5CF6,
            fields: [
                { name: 'Applicant Name', value: applicantName, inline: true },
                { name: 'Discord', value: discordUser ? `${discordUser}` : 'N/A', inline: true },
                { name: 'Status', value: 'Pending', inline: true }
            ]
        }, 'applications');

        res.status(200).json({ success: true, id: result.insertedId });
    } catch (error) {
        console.error('Error handling application webhook:', error);
        res.status(500).json({ error: 'Failed to record application.' });
    }
});

// LIVE PRESENCE: WHO IS CURRENTLY ONLINE
app.get('/api/online-users', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.status(401).json({ error: 'Not authenticated.' });

    try {
        const cutoff = new Date(Date.now() - ONLINE_THRESHOLD_MS);
        const onlineDocs = await db.collection('users')
            .find({ lastSeen: { $gte: cutoff } }, {
                projection: { displayName: 1, discordUser: 1, avatarUrl: 1, presenceStatus: 1, 'login.discordId': 1 }
            })
            .toArray();

        const onlineUsers = onlineDocs.map((user) => ({
            discordId: user.login.discordId,
            displayName: user.displayName || user.discordUser || user.login.discordId,
            avatarUrl: user.avatarUrl || null,
            presenceStatus: user.presenceStatus === 'idle' ? 'idle' : 'active'
        }));

        res.json({ onlineUsers });
    } catch (error) {
        console.error('Error fetching online users:', error);
        res.status(500).json({ error: 'Unable to fetch online users.' });
    }
});

app.get('/api/discord-presence', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.status(401).json({ error: 'Not authenticated.' });

    try {
        const status = await botService.getBotStatus();
        const membersById = new Map();
        (status.discordMembers || []).forEach((member) => {
            const existing = membersById.get(member.userId);
            if (!existing || (!existing.voiceChannelId && member.voiceChannelId)) {
                membersById.set(member.userId, member);
            }
        });
        res.json({ members: [...membersById.values()] });
    } catch (error) {
        console.error('Error fetching Discord presence:', error.message);
        res.status(503).json({ error: 'Discord presence is temporarily unavailable.' });
    }
});

app.post('/api/presence', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !req.session.currentuser) return res.status(401).json({ error: 'Not authenticated.' });

    const presenceStatus = req.body?.status === 'idle' ? 'idle' : 'active';
    try {
        await db.collection('users').updateOne(
            { 'login.discordId': req.session.currentuser },
            { $set: { lastSeen: new Date(), presenceStatus } }
        );
        res.json({ discordId: req.session.currentuser, presenceStatus });
    } catch (error) {
        console.error('Presence status update failed:', error.message);
        res.status(500).json({ error: 'Unable to update presence.' });
    }
});

// ROSTER
app.get('/roster', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    const totalUsers = await db.collection('users').countDocuments();
    try {
        const users = await db.collection('users').find({}, { projection: { 'login.password': 0 } }).toArray();
        const activeUsers = users.filter(user => user.activity === 'Active').length;
        const inactiveUsers = users.filter(user => user.activity === 'Inactive').length;
        const semiActiveUsers = users.filter(user => user.activity === 'Semi-Active').length;
        const loaUsers = users.filter(user => user.activity === 'LOA').length;
        const totalUsers = users.length;
        
        // Add these to the render context later
        res.locals.activeUsers = activeUsers;
        res.locals.inactiveUsers = inactiveUsers;
        res.locals.semiActiveUsers = semiActiveUsers;
        res.locals.loaUsers = loaUsers;
        res.locals.totalUsers = totalUsers;

        const settings = await getSettings();

        const normalizeRank = (rank) => (rank || '')
            .toString()
            .toLowerCase()
            .replace(/\./g, '')
            .trim();

        const rankOrder = {};
        settings.ranks.forEach((rank, index) => {
            rankOrder[normalizeRank(rank.name)] = Number.isFinite(rank.order) ? rank.order : index;
        });

        const houseColorMap = buildColorMap(settings.houses);
        const shiftColorMap = buildColorMap(settings.shifts);
        const activityColorMap = buildColorMap(settings.activities);

        const msPerDay = 1000 * 60 * 60 * 24;
        const today = new Date();
        const currentWeek = getWeekStart(today);

        const inactivityDaysThreshold = Number(settings.alerts?.inactivityDaysThreshold) || 14;
        const inactivityAttendanceThreshold = Number(settings.alerts?.inactivityAttendanceThreshold) || 2;

        const usersWithService = users.map((user) => {
            const hire = user.hireDate ? new Date(user.hireDate) : null;
            const validHireDate = hire instanceof Date && !Number.isNaN(hire.valueOf());
            const daysInService = validHireDate
                ? Math.max(0, Math.floor((today - hire) / msPerDay))
                : 0;

            const promotionSource = user.lastPromotion || user.hireDate;
            const promotion = promotionSource ? new Date(promotionSource) : null;
            const validPromotionDate = promotion instanceof Date && !Number.isNaN(promotion.valueOf());
            const daysInGrade = validPromotionDate
                ? Math.max(0, Math.floor((today - promotion) / msPerDay))
                : 0;

            const userRankObj = settings.ranks.find((r) => normalizeRank(r.name) === normalizeRank(user.accountType));
            const minDaysRequired = Number.isFinite(userRankObj?.minDaysInGrade) && userRankObj.minDaysInGrade > 0
                ? userRankObj.minDaysInGrade
                : null;
            const isPromotionReady = minDaysRequired !== null && daysInGrade >= minDaysRequired;

            const sortedAttendance = (Array.isArray(user.attendance) ? user.attendance : [])
                .slice()
                .sort((a, b) => (b.week || '').localeCompare(a.week || ''));

            let consecutiveMissedMeetings = 0;
            for (const record of sortedAttendance) {
                if (!record.attended) {
                    consecutiveMissedMeetings += 1;
                } else {
                    break;
                }
            }

            let daysSinceSeen = null;
            if (user.lastSeen) {
                daysSinceSeen = Math.max(0, Math.floor((today - new Date(user.lastSeen)) / msPerDay));
            } else if (user.created) {
                daysSinceSeen = Math.max(0, Math.floor((today - new Date(user.created)) / msPerDay));
            }

            const attendanceRecord = sortedAttendance.find((record) => record.week === currentWeek);
            const isOnline = Boolean(user.lastSeen) && (today - new Date(user.lastSeen)) < ONLINE_THRESHOLD_MS;

            const isInactiveRisk = user.activity !== 'LOA' && (
                (daysSinceSeen !== null && daysSinceSeen >= inactivityDaysThreshold) ||
                consecutiveMissedMeetings >= inactivityAttendanceThreshold
            );

            let inactivityReason = '';
            if (isInactiveRisk) {
                if (daysSinceSeen !== null && daysSinceSeen >= inactivityDaysThreshold && consecutiveMissedMeetings >= inactivityAttendanceThreshold) {
                    inactivityReason = `Not seen in ${daysSinceSeen}d & missed ${consecutiveMissedMeetings} meetings`;
                } else if (daysSinceSeen !== null && daysSinceSeen >= inactivityDaysThreshold) {
                    inactivityReason = `Not seen in ${daysSinceSeen} days`;
                } else {
                    inactivityReason = `Missed last ${consecutiveMissedMeetings} meetings`;
                }
            }

            const userObj = {
                ...user,
                timeInService: daysInService,
                timeInGrade: daysInGrade,
                minDaysRequired,
                isPromotionReady,
                daysSinceSeen,
                consecutiveMissedMeetings,
                isInactiveRisk,
                inactivityReason,
                attendedThisWeek: attendanceRecord ? attendanceRecord.attended : false,
                isOnline,
                presenceStatus: user.presenceStatus === 'idle' ? 'idle' : 'active'
            };
            userObj.badges = calculateUserBadges(userObj, settings);

            return userObj;
        });

        usersWithService.sort((a, b) => {
            const rankA = rankOrder[normalizeRank(a.accountType)] ?? Number.MAX_SAFE_INTEGER;
            const rankB = rankOrder[normalizeRank(b.accountType)] ?? Number.MAX_SAFE_INTEGER;

            if (rankA !== rankB) return rankA - rankB;

            const nameA = (a.displayName || a.discordUser || a.login?.discordId || '').toString();
            const nameB = (b.displayName || b.discordUser || b.login?.discordId || '').toString();
            return nameA.localeCompare(nameB);
        });

        // INSERT BLANK PLACEHOLDER ROWS FOR ANY RANKS WITH UNFILLED CAPACITY
        const sortedRanks = settings.ranks.slice().sort((a, b) => (a.order ?? 0) - (b.order ?? 0));
        const knownRankKeys = new Set(sortedRanks.map((rank) => normalizeRank(rank.name)));
        const rosterRows = [];
        const rankVacancyCounts = {};

        sortedRanks.forEach((rank) => {
            const rankKey = normalizeRank(rank.name);
            const membersOfRank = usersWithService.filter((user) => normalizeRank(user.accountType) === rankKey);
            rosterRows.push(...membersOfRank);

            const vacancies = Number.isFinite(rank.capacity)
                ? Math.max(0, rank.capacity - membersOfRank.length)
                : 0;
            rankVacancyCounts[rank.name] = vacancies;

            if (vacancies > 0) {
                for (let i = 0; i < vacancies; i += 1) {
                    rosterRows.push({ isVacant: true, accountType: rank.name });
                }
            }
        });

        // KEEP ANY USERS WHOSE RANK NO LONGER EXISTS IN SETTINGS AT THE END
        rosterRows.push(...usersWithService.filter((user) => !knownRankKeys.has(normalizeRank(user.accountType))));

        const onlineUsers = usersWithService
            .filter((user) => user.isOnline)
            .map((user) => ({
                discordId: user.login.discordId,
                displayName: user.displayName || user.discordUser || user.login.discordId,
                avatarUrl: user.avatarUrl || null
            }));

        const promotionReadyUsers = usersWithService.filter((u) => u.isPromotionReady).length;
        const inactivityRiskUsers = usersWithService.filter((u) => u.isInactiveRisk).length;

        const hosts = await db.collection('hosts').find({}).sort({ displayName: 1 }).toArray();

        res.render('pages/roster', {
            page: 'roster',
            hosts,
            users: rosterRows,
            totalUsers,
            activeUsers,
            inactiveUsers,
            semiActiveUsers,
            loaUsers,
            promotionReadyUsers,
            inactivityRiskUsers,
            currentWeek,
            settings,
            houseColorMap,
            shiftColorMap,
            activityColorMap,
            onlineUsers,
            rankVacancyCounts
        });
    } catch (error) {
        console.error('Error fetching users:', error);
        res.status(500).send('Error fetching users.');
    }
});

// FUTURE ROSTER PLANNER
app.get('/roster-planner', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to plan the roster.');
        return res.redirect('/dashboard');
    }

    try {
        const currentWeek = getWeekStart(new Date());
        const requestedWeek = /^\d{4}-\d{2}-\d{2}$/.test(req.query.week || '')
            ? getWeekStart(req.query.week)
            : addDays(currentWeek, 7);
        const [settings, users, savedPlan] = await Promise.all([
            getSettings(),
            db.collection('users').find({}, { projection: { 'login.password': 0 } }).toArray(),
            db.collection('rosterPlans').findOne({ week: requestedWeek })
        ]);

        const plannedAssignments = new Map((savedPlan?.assignments || []).map((assignment) => [
            assignment.discordId,
            assignment
        ]));
        const ranks = settings.ranks.slice().sort((a, b) => (a.order ?? 0) - (b.order ?? 0));
        const rankNames = new Set(ranks.map((rank) => rank.name));
        const lanes = ranks.map((rank) => ({ ...rank, users: [] }));
        const lanesByRank = new Map(lanes.map((lane) => [lane.name, lane]));
        const excludedUsers = [];

        users.forEach((user) => {
            const assignment = plannedAssignments.get(user.login.discordId);
            if (savedPlan && assignment?.excluded === true) {
                excludedUsers.push(user);
                return;
            }
            const plannedRank = rankNames.has(assignment?.accountType)
                ? assignment.accountType
                : savedPlan
                    ? null
                    : user.accountType;
            const lane = lanesByRank.get(plannedRank);
            if (lane) {
                lane.users.push({
                    ...user,
                    plannedPosition: Number.isFinite(assignment?.position) ? assignment.position : Number.MAX_SAFE_INTEGER
                });
            }
        });

        lanes.forEach((lane) => lane.users.sort((a, b) => (
            a.plannedPosition - b.plannedPosition || (a.displayName || a.discordUser || '').localeCompare(b.displayName || b.discordUser || '')
        )));

        res.render('pages/roster-planner', {
            page: 'roster-planner',
            planWeek: requestedWeek,
            lanes,
            excludedUsers,
            hasSavedPlan: Boolean(savedPlan)
        });
    } catch (error) {
        console.error('Error loading roster planner:', error);
        res.status(500).send('Error loading roster planner.');
    }
});

// SAVE A DRAFT OF FUTURE RANK ASSIGNMENTS AND ORDERING
app.post('/roster-planner/save', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to save roster plans.');
        return res.redirect('/dashboard');
    }

    const { week, assignments } = req.body;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(week || '')) return res.redirect('/roster-planner');

    try {
        const parsedAssignments = JSON.parse(assignments || '[]');
        if (!Array.isArray(parsedAssignments)) throw new Error('Assignments must be an array.');

        const settings = await getSettings();
        const rankNames = new Set(settings.ranks.map((rank) => rank.name));
        const uniqueIds = new Set();
        const validAssignments = parsedAssignments.map((assignment, position) => {
            if (!assignment || typeof assignment.discordId !== 'string' || (assignment.excluded !== true && !rankNames.has(assignment.accountType))) {
                throw new Error('Invalid roster plan assignment.');
            }
            if (uniqueIds.has(assignment.discordId)) throw new Error('Duplicate roster plan assignment.');
            uniqueIds.add(assignment.discordId);
            return {
                discordId: assignment.discordId,
                ...(assignment.excluded === true ? { excluded: true } : { accountType: assignment.accountType }),
                position
            };
        });

        const existingUsers = await db.collection('users').countDocuments({
            'login.discordId': { $in: validAssignments.map((assignment) => assignment.discordId) }
        });
        if (existingUsers !== validAssignments.length) throw new Error('Roster plan references an unknown user.');

        await db.collection('rosterPlans').updateOne(
            { week },
            {
                $set: {
                    assignments: validAssignments,
                    updatedAt: new Date().toISOString().slice(0, 19),
                    updatedBy: req.session.currentuser
                }
            },
            { upsert: true }
        );

        req.flash('success_msg', `Roster plan saved for week of ${week}.`);
        res.redirect(`/roster-planner?week=${week}`);
    } catch (error) {
        console.error('Error saving roster plan:', error);
        req.flash('error_msg', 'Unable to save the roster plan.');
        res.redirect(`/roster-planner?week=${week}`);
    }
});

async function renderGuidelinePage(req, res, slug, title) {
    if (!req.session.loggedin) return res.redirect('/');

    if (slug === 'higher-guidelines' && !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to view Higher Guidelines.');
        return res.redirect('/dashboard');
    }

    try {
        const document = await db.collection('guidelineDocuments').findOne({ slug });
        res.render('pages/guidelines', {
            page: slug,
            title,
            content: document?.content || (slug === 'staff-guidelines' ? DEFAULT_STAFF_GUIDELINES_HTML : ''),
            updatedAt: document?.updatedAt || null,
            canEditGuidelines: hasGodAccess(req)
        });
    } catch (error) {
        console.error(`Error loading ${slug}:`, error);
        res.status(500).send('Error loading guidelines.');
    }
}

app.get('/staff-guidelines', requireDatabase, (req, res) => renderGuidelinePage(req, res, 'staff-guidelines', 'Staff Guidelines'));
app.get('/community-host-guidelines', requireDatabase, (req, res) => renderGuidelinePage(req, res, 'community-host-guidelines', 'Community Host Guidelines'));
app.get('/higher-guidelines', requireDatabase, (req, res) => renderGuidelinePage(req, res, 'higher-guidelines', 'Higher Guidelines'));

function sanitizeGuidelineContent(content) {
    return content
        .replace(/<\/?(?:script|style|iframe|object|embed|form|input|button)[^>]*>/gi, '')
        .replace(/\son\w+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
        .replace(/(?:href|src)\s*=\s*(?:"\s*javascript:[^"]*"|'\s*javascript:[^']*'|\s*javascript:[^\s>]*)/gi, '');
}

// SAVE A GUIDELINE DOCUMENT
app.post('/guidelines/:slug', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'You are not authorized to edit guidelines.');
        return res.redirect('/dashboard');
    }

    const titles = {
        'staff-guidelines': 'Staff Guidelines',
        'community-host-guidelines': 'Community Host Guidelines',
        'higher-guidelines': 'Higher Guidelines'
    };
    const { slug } = req.params;
    const content = sanitizeGuidelineContent((req.body.content || '').toString().trim());
    if (!titles[slug]) return res.redirect('/dashboard');
    if (content.length > 500000) {
        req.flash('error_msg', 'Guidelines must be 500,000 characters or fewer.');
        return res.redirect(`/${slug}`);
    }

    try {
        await db.collection('guidelineDocuments').updateOne(
            { slug },
            {
                $set: {
                    content,
                    updatedAt: new Date().toISOString().slice(0, 19),
                    updatedBy: req.session.currentuser
                }
            },
            { upsert: true }
        );
        req.flash('success_msg', `${titles[slug]} updated.`);
        res.redirect(`/${slug}`);
    } catch (error) {
        console.error(`Error saving ${slug}:`, error);
        req.flash('error_msg', 'Unable to save guidelines.');
        res.redirect(`/${slug}`);
    }
});

// Persisted Bingo images are served from MongoDB so deployments do not remove uploaded assets.
app.get('/uploads/bingo/:filename', requireDatabase, async (req, res, next) => {
    const filename = (req.params.filename || '').toString();
    if (!/^[A-Za-z0-9._-]+$/.test(filename)) return next();

    try {
        const image = await db.collection('bingoImages').findOne(
            { _id: filename },
            { projection: { contentType: 1, data: 1 } }
        );
        if (image?.data) {
            return res.type(image.contentType || 'application/octet-stream').send(image.data.buffer || image.data);
        }

        const diskPath = path.join(BINGO_IMAGE_DIR, filename);
        if (!fs.existsSync(diskPath)) return next();
        const data = await fs.promises.readFile(diskPath);
        const contentTypeByExtension = {
            '.png': 'image/png',
            '.jpg': 'image/jpeg',
            '.webp': 'image/webp'
        };
        const contentType = contentTypeByExtension[path.extname(filename).toLowerCase()] || 'application/octet-stream';
        await db.collection('bingoImages').updateOne(
            { _id: filename },
            { $set: { contentType, data, updatedAt: new Date() } },
            { upsert: true }
        );
        return res.type(contentType).send(data);
    } catch (error) {
        console.error('Error loading Bingo image:', error);
        next(error);
    }
});

// BINGO BOARD
app.get('/bingo', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) return res.redirect('/');

    try {
        const [settings, users] = await Promise.all([
            getSettings(),
            db.collection('users').find({}, { projection: { 'login.password': 0 } }).toArray()
        ]);
        const {
            templates: bingoTemplates,
            activeTemplateId: activeBingoTemplateId,
            activeTemplate,
            bingoGoals: activeBingoGoals
        } = getBingoTemplateConfig(settings);
        const requestedPreviewTemplateId = (req.query.previewTemplateId ?? '').toString().trim();
        const previewTemplate = hasGodAccess(req) && requestedPreviewTemplateId
            ? bingoTemplates.find((template) => template.id === requestedPreviewTemplateId)
            : null;
        const boardTemplate = previewTemplate || activeTemplate;
        const bingoGoals = boardTemplate.goals;
        const isBingoTemplatePreview = Boolean(previewTemplate && previewTemplate.id !== activeBingoTemplateId);
        const editorTemplate = boardTemplate;
        const playableBingoGoals = bingoGoals;

        const sortedRanks = settings.ranks.slice().sort((a, b) => (a.order ?? 0) - (b.order ?? 0));
        const baselineOrder = getBingoEligibilityOrder(settings);
        const groups = sortedRanks.filter((rank) => (
            Number.isFinite(baselineOrder) && (rank.order ?? 0) >= baselineOrder
        )).map((rank) => ({
            name: rank.name,
            users: users
                .filter((user) => (
                    (user.accountType || '').toString().toLowerCase().replace(/\./g, '').trim()
                    === (rank.name || '').toString().toLowerCase().replace(/\./g, '').trim()
                ))
                .sort((a, b) => (a.displayName || a.discordUser || '').localeCompare(b.displayName || b.discordUser || ''))
        })).filter((group) => group.users.length);

        const totalParticipants = groups.reduce((acc, g) => acc + g.users.length, 0);
        let totalCompletedTasks = 0;
        let totalPossibleTasks = totalParticipants * playableBingoGoals.length;
        let totalBingoHp = 0;
        let totalBingoCc = 0;

        groups.forEach(g => {
            g.users.forEach(u => {
                let userHpTotal = 0;
                let userCcTotal = 0;
                if (u.bingoProgress) {
                    bingoGoals.forEach(goal => {
                        if (!u.bingoProgress[goal.id]) return;
                        totalCompletedTasks += 1;
                        const rewardValue = getBingoGoalRewardValue(goal);
                        if (goal.group === 'hp') userHpTotal += rewardValue;
                        if (goal.group === 'cc') userCcTotal += rewardValue;
                    });
                }
                const storedHpTotal = Number(u.bingoTotals?.hp);
                const storedCcTotal = Number(u.bingoTotals?.cc);
                const displayHpTotal = Number.isFinite(storedHpTotal) ? storedHpTotal : userHpTotal;
                const displayCcTotal = Number.isFinite(storedCcTotal) ? storedCcTotal : userCcTotal;
                u.calculatedBingoTotals = { hp: displayHpTotal, cc: displayCcTotal };
                totalBingoHp += displayHpTotal;
                totalBingoCc += displayCcTotal;
            });
        });

        const completionPercentage = totalPossibleTasks > 0 ? Math.round((totalCompletedTasks / totalPossibleTasks) * 100) : 0;
        const houseColorMap = Object.fromEntries((settings?.houses || []).map(h => [h.name, h.color]));

        res.render('pages/bingo', {
            page: 'bingo',
            groups,
            bingoGoals,
            playableBingoGoalCount: playableBingoGoals.length,
            bingoTemplates,
            activeBingoTemplateId,
            activeBingoTemplateName: activeTemplate.name,
            centerSlot: activeTemplate.centerSlot,
            fillerSlots: activeTemplate.fillerSlots,
            activeBingoGoals,
            editorTemplateId: editorTemplate.id,
            editorTemplateName: editorTemplate.name,
            editorBingoGoals: editorTemplate.goals,
            editorCenterSlot: editorTemplate.centerSlot,
            editorFillerSlots: editorTemplate.fillerSlots,
            bingoBoardTemplateId: boardTemplate.id,
            bingoBoardTemplateName: boardTemplate.name,
            isBingoTemplatePreview,
            bingoBoardCenterSlot: boardTemplate.centerSlot,
            bingoBoardFillerSlots: boardTemplate.fillerSlots,
            currentUserDiscordId: req.session.currentuser,
            totalParticipants,
            totalCompletedTasks,
            totalPossibleTasks,
            completionPercentage,
            totalBingoHp,
            totalBingoCc,
            houseColorMap,
            canManageBingo: hasManagementAccess(req),
            canManageBingoTemplates: hasGodAccess(req)
        });
    } catch (error) {
        console.error('Error loading Bingo board:', error);
        res.status(500).send('Error loading Bingo board.');
    }
});

// TOGGLE ONE BINGO TARGET FOR A STAFF MEMBER
app.post('/bingo/toggle', requireDatabase, async (req, res) => {
    if (!req.session.loggedin) {
        if (req.xhr || req.headers['x-requested-with'] === 'XMLHttpRequest') {
            return res.status(403).json({ error: 'Unauthorized.' });
        }
        req.flash('error_msg', 'You are not authorized to update the Bingo board.');
        return res.redirect('/bingo');
    }

    const { discordId, goalId } = req.body;
    if (!discordId || !goalId) {
        if (req.xhr || req.headers['x-requested-with'] === 'XMLHttpRequest') {
            return res.status(400).json({ error: 'Invalid parameters.' });
        }
        return res.redirect('/bingo');
    }

    try {
        const canManageBingo = hasManagementAccess(req);
        const requesterDiscordId = (req.session.currentuser ?? '').toString().trim();
        if (!canManageBingo && requesterDiscordId !== discordId) {
            if (req.xhr || req.headers['x-requested-with'] === 'XMLHttpRequest') {
                return res.status(403).json({ error: 'You can only update your own Bingo goals.' });
            }
            req.flash('error_msg', 'You can only update your own Bingo goals.');
            return res.redirect('/bingo');
        }

        const [settings, user] = await Promise.all([
            getSettings(),
            db.collection('users').findOne(
                { 'login.discordId': discordId },
                { projection: { accountType: 1, bingoProgress: 1 } }
            )
        ]);
        const { bingoGoals } = getBingoTemplateConfig(settings);
        const selectedGoal = bingoGoals.find((goal) => goal.id === goalId);
        if (!selectedGoal) {
            if (req.xhr || req.headers['x-requested-with'] === 'XMLHttpRequest') {
                return res.status(400).json({ error: 'Invalid goal.' });
            }
            return res.redirect('/bingo');
        }
        if (!user) {
            if (req.xhr || req.headers['x-requested-with'] === 'XMLHttpRequest') {
                return res.status(404).json({ error: 'User not found.' });
            }
            return res.redirect('/bingo');
        }

        if (!isEligibleForBingo(settings, user.accountType)) {
            if (req.xhr || req.headers['x-requested-with'] === 'XMLHttpRequest') {
                return res.status(400).json({ error: 'User is not in an eligible rank for Bingo.' });
            }
            return res.redirect('/bingo');
        }

        const completed = Boolean(user.bingoProgress && user.bingoProgress[goalId]);
        const nextState = !completed;

        await db.collection('users').updateOne(
            { 'login.discordId': discordId },
            { $set: { [`bingoProgress.${goalId}`]: nextState } }
        );

        if (req.xhr || req.headers['x-requested-with'] === 'XMLHttpRequest') {
            return res.json({ success: true, completed: nextState });
        }

        res.redirect('/bingo');
    } catch (error) {
        console.error('Error updating Bingo board:', error);
        if (req.xhr || req.headers['x-requested-with'] === 'XMLHttpRequest') {
            return res.status(500).json({ error: 'Unable to update Bingo board.' });
        }
        req.flash('error_msg', 'Unable to update the Bingo board.');
        res.redirect('/bingo');
    }
});

// SAVE A STAFF MEMBER'S CURRENT BINGO TOTALS
app.post('/bingo/totals', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to update Bingo totals.');
        return res.redirect('/bingo');
    }

    const { discordId, hp, cc } = req.body;
    const hpTotal = (hp ?? '').toString().trim();
    const ccTotal = (cc ?? '').toString().trim();
    if (!discordId || hpTotal.length > 100 || ccTotal.length > 100) {
        return res.redirect('/bingo');
    }

    try {
        const [settings, user] = await Promise.all([
            getSettings(),
            db.collection('users').findOne(
                { 'login.discordId': discordId },
                { projection: { accountType: 1 } }
            )
        ]);
        if (!isEligibleForBingo(settings, user?.accountType)) {
            return res.redirect('/bingo');
        }

        await db.collection('users').updateOne(
            { 'login.discordId': discordId },
            { $set: { bingoTotals: { hp: hpTotal, cc: ccTotal } } }
        );

        if (req.headers['x-requested-with'] === 'XMLHttpRequest' || req.accepts('json')) {
            return res.json({ success: true });
        }
        res.redirect('/bingo');
    } catch (error) {
        console.error('Error updating Bingo totals:', error);
        if (req.headers['x-requested-with'] === 'XMLHttpRequest' || req.accepts('json')) {
            return res.status(500).json({ error: 'Unable to update Bingo totals.' });
        }
        req.flash('error_msg', 'Unable to update Bingo totals.');
        res.redirect('/bingo');
    }
});

// CLEAR ALL BINGO TARGETS FOR THE NEW WEEK
app.post('/bingo/reset', requireDatabase, async (req, res) => {
    if (!req.session.loggedin || !hasManagementAccess(req)) {
        req.flash('error_msg', 'You are not authorized to reset the Bingo board.');
        return res.redirect('/bingo');
    }

    try {
        if (!hasGodAccess(req)) {
            const existingRequest = await db.collection('resetRequests').findOne({
                type: 'bingo',
                status: 'pending'
            });
            if (existingRequest) {
                req.flash('error_msg', 'A Bingo reset request is already pending approval.');
                return res.redirect('/bingo');
            }
            await db.collection('resetRequests').insertOne({
                type: 'bingo',
                status: 'pending',
                requestedBy: req.session.currentuser,
                requestedAt: new Date()
            });
            req.flash('success_msg', 'Reset request submitted to Gods and Developers for approval.');
            return res.redirect('/bingo');
        }

        await db.collection('users').updateMany({}, { $unset: { bingoProgress: '', bingoTotals: '' } });
        req.flash('success_msg', 'Bingo board reset for the new week.');
        res.redirect('/bingo');
    } catch (error) {
        console.error('Error resetting Bingo board:', error);
        req.flash('error_msg', 'Unable to reset the Bingo board.');
        res.redirect('/bingo');
    }
});

// CREATE A NEW BINGO TEMPLATE
app.post('/bingo/templates', requireDatabase, handleBingoTemplateUpload, async (req, res) => {
    const redirectPath = resolveBingoReturnPath(req.body.returnTo, '/bingo');
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'You are not authorized to create Bingo templates.');
        return res.redirect(redirectPath);
    }

    const templateName = (req.body.templateName ?? '').toString().trim();
    const centerText = (req.body.centerText ?? 'FREE').toString().trim().slice(0, 80) || 'FREE';
    const parsedGoals = parseBingoGoalsFromTemplateRequest(req.body);

    if (!templateName || templateName.length > 80) {
        req.flash('error_msg', 'Template name is required and must be 80 characters or fewer.');
        return res.redirect(redirectPath);
    }
    if (parsedGoals.length < 1 || parsedGoals.length > 30) {
        req.flash('error_msg', 'Template must contain between 1 and 30 goals (one goal per line).');
        return res.redirect(redirectPath);
    }

    const goals = await Promise.all(parsedGoals.map(async (goal, index) => ({
        id: String(index + 1),
        label: String(index + 1),
        target: goal.target,
        challenge: goal.challenge,
        group: inferBingoGoalGroup(goal.target),
        rewardValue: getBingoGoalRewardValue({
            target: goal.target,
            group: inferBingoGoalGroup(goal.target)
        }),
        imageUrl: getBingoGoalUpload(req, index) ? await saveBingoGoalImage(getBingoGoalUpload(req, index)) : null
    })));
    const templateId = `template-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
    const centerImage = getBingoCenterUpload(req);
    const fillerPositions = getUploadedBingoFillerPositions(req);
    const fillerSlots = await Promise.all(fillerPositions.map(async (position) => {
        const file = getBingoFillerUpload(req, position);
        return position === null || !file ? null : { position, imageUrl: await saveBingoGoalImage(file) };
    }));

    try {
        const settings = await getSettings();
        const currentConfig = getBingoTemplateConfig(settings);
        const nextTemplates = [
            ...currentConfig.templates,
            {
                id: templateId,
                name: templateName,
                goals,
                centerSlot: {
                    text: centerText,
                    imageUrl: centerImage ? await saveBingoGoalImage(centerImage) : null
                },
                fillerSlots: fillerSlots.filter(Boolean)
            }
        ];

        await db.collection('settings').updateOne(
            { _id: 'appSettings' },
            {
                $set: {
                    bingoTemplates: nextTemplates,
                    activeBingoTemplateId: currentConfig.activeTemplateId
                }
            }
        );

        req.flash('success_msg', `Created bingo template "${templateName}".`);
        res.redirect(redirectPath);
    } catch (error) {
        console.error('Error creating Bingo template:', error);
        req.flash('error_msg', 'Unable to create Bingo template.');
        res.redirect(redirectPath);
    }
});

// UPDATE AN EXISTING BINGO TEMPLATE
app.post('/bingo/templates/update', requireDatabase, handleBingoTemplateUpload, async (req, res) => {
    const redirectPath = resolveBingoReturnPath(req.body.returnTo, '/bingo');
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'You are not authorized to edit Bingo templates.');
        return res.redirect(redirectPath);
    }

    const templateId = (req.body.templateId ?? '').toString().trim();
    const templateName = (req.body.templateName ?? '').toString().trim();
    const centerText = (req.body.centerText ?? 'FREE').toString().trim().slice(0, 80) || 'FREE';
    const parsedGoals = parseBingoGoalsFromTemplateRequest(req.body);

    if (!templateId) {
        req.flash('error_msg', 'Template selection is required.');
        return res.redirect(redirectPath);
    }
    if (!templateName || templateName.length > 80) {
        req.flash('error_msg', 'Template name is required and must be 80 characters or fewer.');
        return res.redirect(redirectPath);
    }
    if (parsedGoals.length < 1 || parsedGoals.length > 30) {
        req.flash('error_msg', 'Template must contain between 1 and 30 goals (one goal per line).');
        return res.redirect(redirectPath);
    }

    try {
        const settings = await getSettings();
        const currentConfig = getBingoTemplateConfig(settings);
        const existingTemplate = currentConfig.templates.find((template) => template.id === templateId);
        if (!existingTemplate) {
            req.flash('error_msg', 'Selected Bingo template was not found.');
            return res.redirect(redirectPath);
        }

        const goals = await Promise.all(parsedGoals.map(async (goal, index) => ({
            id: String(index + 1),
            label: String(index + 1),
            target: goal.target,
            challenge: goal.challenge,
            group: inferBingoGoalGroup(goal.target),
            rewardValue: getBingoGoalRewardValue({
                target: goal.target,
                group: inferBingoGoalGroup(goal.target)
            }),
            imageUrl: getBingoGoalUpload(req, index)
                ? await saveBingoGoalImage(getBingoGoalUpload(req, index))
                : existingTemplate.goals[index]?.imageUrl || null
        })));
        const centerImage = getBingoCenterUpload(req);
        const removeCenterImage = req.body.removeCenterImage === 'true';
        const centerSlot = {
            text: centerText,
            imageUrl: centerImage
                ? await saveBingoGoalImage(centerImage)
                : (removeCenterImage ? null : existingTemplate.centerSlot?.imageUrl || null)
        };
        const fillerPositions = getUploadedBingoFillerPositions(req);
        const removeFillerPositions = new Set(getBingoFillerPositions(req.body.removeFillerPositions).filter((position) => position !== null));
        const uploadedFillerSlots = await Promise.all(fillerPositions.map(async (position) => {
            const file = getBingoFillerUpload(req, position);
            return position === null || !file ? null : { position, imageUrl: await saveBingoGoalImage(file) };
        }));
        const fillerSlotMap = new Map((existingTemplate.fillerSlots || [])
            .filter((slot) => !removeFillerPositions.has(slot.position))
            .map((slot) => [slot.position, slot]));
        uploadedFillerSlots.filter(Boolean).forEach((slot) => fillerSlotMap.set(slot.position, slot));
        const fillerSlots = [...fillerSlotMap.values()];

        const nextTemplates = currentConfig.templates.map((template) => (
            template.id === templateId
                ? { ...template, name: templateName, goals, centerSlot, fillerSlots }
                : template
        ));

        await db.collection('settings').updateOne(
            { _id: 'appSettings' },
            {
                $set: {
                    bingoTemplates: nextTemplates,
                    activeBingoTemplateId: currentConfig.activeTemplateId
                }
            }
        );
        await Promise.all((existingTemplate.fillerSlots || [])
            .filter((slot) => removeFillerPositions.has(slot.position))
            .map((slot) => deleteBingoGoalImage(slot.imageUrl)));
        if (removeCenterImage && existingTemplate.centerSlot?.imageUrl) {
            await deleteBingoGoalImage(existingTemplate.centerSlot.imageUrl);
        }

        req.flash('success_msg', `Updated bingo template "${templateName}".`);
        res.redirect(redirectPath);
    } catch (error) {
        console.error('Error updating Bingo template:', error);
        req.flash('error_msg', 'Unable to update Bingo template.');
        res.redirect(redirectPath);
    }
});

// DELETE A USER-CREATED BINGO TEMPLATE
app.post('/bingo/templates/delete', requireDatabase, async (req, res) => {
    const redirectPath = resolveBingoReturnPath(req.body.returnTo, '/bingo');
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'You are not authorized to delete Bingo templates.');
        return res.redirect(redirectPath);
    }

    const templateId = (req.body.templateId ?? '').toString().trim();
    if (!templateId) {
        req.flash('error_msg', 'Template selection is required.');
        return res.redirect(redirectPath);
    }

    try {
        const settings = await getSettings();
        const currentConfig = getBingoTemplateConfig(settings);
        const builtInTemplateIds = new Set(['default-weekly', 'halloween-edition']);
        const templateToDelete = currentConfig.templates.find((template) => template.id === templateId);

        if (!templateToDelete) {
            req.flash('error_msg', 'Selected Bingo template was not found.');
            return res.redirect(redirectPath);
        }
        if (builtInTemplateIds.has(templateId)) {
            req.flash('error_msg', 'Built-in Bingo templates cannot be deleted.');
            return res.redirect(redirectPath);
        }

        const nextTemplates = currentConfig.templates.filter((template) => template.id !== templateId);
        const deletingActiveTemplate = currentConfig.activeTemplateId === templateId;
        const nextActiveTemplate = deletingActiveTemplate
            ? nextTemplates[0]
            : currentConfig.activeTemplate;

        if (!nextActiveTemplate) {
            req.flash('error_msg', 'At least one Bingo template must remain.');
            return res.redirect(redirectPath);
        }

        await db.collection('settings').updateOne(
            { _id: 'appSettings' },
            {
                $set: {
                    bingoTemplates: nextTemplates,
                    activeBingoTemplateId: nextActiveTemplate.id
                }
            }
        );

        if (deletingActiveTemplate) {
            await db.collection('users').updateMany({}, { $unset: { bingoProgress: '', bingoTotals: '' } });
        }

        const remainingImageUrls = new Set(nextTemplates.flatMap(getBingoTemplateImageUrls));
        await Promise.all(
            getBingoTemplateImageUrls(templateToDelete)
                .filter((imageUrl) => !remainingImageUrls.has(imageUrl))
                .map(deleteBingoGoalImage)
        );

        req.flash(
            'success_msg',
            deletingActiveTemplate
                ? `Deleted "${templateToDelete.name}" and activated "${nextActiveTemplate.name}". Weekly Bingo progress was reset.`
                : `Deleted Bingo template "${templateToDelete.name}".`
        );
        res.redirect(redirectPath);
    } catch (error) {
        console.error('Error deleting Bingo template:', error);
        req.flash('error_msg', 'Unable to delete Bingo template.');
        res.redirect(redirectPath);
    }
});

// ACTIVATE A BINGO TEMPLATE AND RESET WEEKLY PROGRESS
app.post('/bingo/templates/activate', requireDatabase, async (req, res) => {
    const redirectPath = resolveBingoReturnPath(req.body.returnTo, '/bingo');
    if (!req.session.loggedin || !hasGodAccess(req)) {
        req.flash('error_msg', 'You are not authorized to switch Bingo templates.');
        return res.redirect(redirectPath);
    }

    const templateId = (req.body.templateId ?? '').toString().trim();
    if (!templateId) {
        req.flash('error_msg', 'Template selection is required.');
        return res.redirect(redirectPath);
    }

    try {
        const settings = await getSettings();
        const currentConfig = getBingoTemplateConfig(settings);
        const nextTemplate = currentConfig.templates.find((template) => template.id === templateId);
        if (!nextTemplate) {
            req.flash('error_msg', 'Selected Bingo template was not found.');
            return res.redirect(redirectPath);
        }

        await Promise.all([
            db.collection('settings').updateOne(
                { _id: 'appSettings' },
                { $set: { bingoTemplates: currentConfig.templates, activeBingoTemplateId: templateId } }
            ),
            db.collection('users').updateMany({}, { $unset: { bingoProgress: '', bingoTotals: '' } })
        ]);

        req.flash('success_msg', `Activated "${nextTemplate.name}" and reset weekly Bingo progress.`);
        res.redirect(redirectPath);
    } catch (error) {
        console.error('Error activating Bingo template:', error);
        req.flash('error_msg', 'Unable to activate Bingo template.');
        res.redirect(redirectPath);
    }
});

// ==========================================
// NATIVE MOBILE APP REST API (v1)
// ==========================================

function apiRequireAuth(req, res, next) {
    if (shuttingDown || !isDatabaseReady || !db) {
        return res.status(503).json({ success: false, error: 'Database is temporarily unavailable.' });
    }
    if (!req.session.loggedin || !req.session.currentuser) {
        return res.status(401).json({ success: false, error: 'Unauthorized. Please log in.' });
    }
    next();
}

app.post('/api/v1/auth/accept-terms', apiRequireAuth, async (req, res) => {
    const accepted = req.body.accepted === true
        || req.body.accepted === 'true'
        || req.body.accepted === '1';
    if (!accepted) {
        return res.status(400).json({ success: false, error: 'Explicit acceptance is required.' });
    }

    try {
        const result = await db.collection('users').updateOne(
            { 'login.discordId': req.session.currentuser },
            {
                $set: {
                    termsAcceptance: {
                        version: TERMS_VERSION,
                        acceptedAt: new Date().toISOString()
                    }
                }
            }
        );
        if (!result.matchedCount) {
            return res.status(404).json({ success: false, error: 'User account not found.' });
        }

        req.session.termsAcceptedVersion = TERMS_VERSION;
        return res.json({ success: true, termsVersion: TERMS_VERSION });
    } catch (error) {
        console.error('API Terms acceptance could not be recorded:', error);
        return res.status(500).json({ success: false, error: 'Unable to record Terms acceptance.' });
    }
});

app.post('/api/v1/auth/login', requireDatabase, async (req, res) => {
    const clientIp = req.ip || req.connection?.remoteAddress || 'unknown';
    const discordId = (req.body.discordId || '').toString().trim();
    const password = (req.body.password || '').toString();

    if (!discordId || !password) {
        return res.status(400).json({ success: false, error: 'Discord ID and password are required.' });
    }

    try {
        const userDoc = await db.collection('users').findOne({ 'login.discordId': discordId });
        if (!userDoc || !userDoc.login?.password) {
            return res.status(401).json({ success: false, error: 'Invalid Discord ID or password.' });
        }

        const isMatch = await bcrypt.compare(password, userDoc.login.password);
        if (!isMatch) {
            return res.status(401).json({ success: false, error: 'Invalid Discord ID or password.' });
        }

        if (userDoc.suspended) {
            return res.status(403).json({ success: false, error: 'Account suspended.' });
        }

        const currentAccountType = userDoc.accountType || 'Tired Esquire';
        const currentIsDeveloper = Boolean(userDoc.isDeveloper);

        req.session.regenerate((err) => {
            if (err) {
                return res.status(500).json({ success: false, error: 'Session initialization failed.' });
            }
            req.session.loggedin = true;
            req.session.currentuser = discordId;
            req.session.accountType = currentAccountType;
            req.session.isDeveloper = currentIsDeveloper;
            req.session.termsAcceptedVersion = userDoc.termsAcceptance?.version === TERMS_VERSION ? TERMS_VERSION : null;

            db.collection('users').findOneAndUpdate(
                { 'login.discordId': discordId },
                {
                    $set: {
                        lastSeen: new Date(),
                        'security.lastLoginAt': new Date(),
                        'security.lastLoginIp': clientIp
                    }
                },
                { projection: { 'security.lastLoginIp': 1 }, returnDocument: 'before' }
            ).then((previousUser) => {
                const previousIp = (previousUser?.security?.lastLoginIp || '').toString().trim();
                if (previousIp && previousIp !== clientIp && clientIp !== 'unknown') {
                    const ipAlertMessage = [
                        '🔔 New login detected for your Drowsy Vocals account.',
                        `Current IP: ${clientIp}`,
                        `Previous IP: ${previousIp}`,
                        'If this was not you, change your password immediately and contact management.'
                    ].join('\n');
                    sendBotDirectMessage(discordId, ipAlertMessage)
                        .catch((dmError) => console.error('Failed to send API login security DM:', dmError.message));
                }
            }).catch((presenceError) => console.error('API login presence update failed:', presenceError.message));

            return res.json({
                success: true,
                termsAcceptanceRequired: userDoc.termsAcceptance?.version !== TERMS_VERSION,
                termsUrl: '/terms',
                acceptTermsUrl: '/api/v1/auth/accept-terms',
                user: {
                    discordId: userDoc.login.discordId,
                    name: userDoc.displayName || userDoc.discordUser || userDoc.name || userDoc.login.discordId,
                    accountType: currentAccountType,
                    isDeveloper: currentIsDeveloper,
                    avatar: userDoc.avatar || ''
                }
            });
        });
    } catch (error) {
        console.error('API login error:', error);
        return res.status(500).json({ success: false, error: 'Login server error.' });
    }
});

app.get('/api/v1/auth/me', apiRequireAuth, async (req, res) => {
    try {
        const userDoc = await db.collection('users').findOne({ 'login.discordId': req.session.currentuser });
        if (!userDoc) {
            return res.status(404).json({ success: false, error: 'User not found.' });
        }
        return res.json({
            success: true,
            user: {
                discordId: userDoc.login?.discordId || req.session.currentuser,
                name: userDoc.displayName || userDoc.discordUser || userDoc.name || userDoc.login?.discordId || req.session.currentuser,
                accountType: userDoc.accountType || req.session.accountType,
                isDeveloper: Boolean(userDoc.isDeveloper),
                avatar: userDoc.avatar || ''
            }
        });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to retrieve profile.' });
    }
});

app.post('/api/v1/auth/logout', (req, res) => {
    req.session.destroy(() => {
        res.json({ success: true, message: 'Logged out successfully.' });
    });
});

app.get('/api/v1/dashboard', apiRequireAuth, async (req, res) => {
    try {
        const [totalMembers, activeLoasCount, totalEvents, recentLoas] = await Promise.all([
            db.collection('users').countDocuments({ suspended: { $ne: true } }),
            db.collection('loas').countDocuments({ status: 'Approved' }),
            db.collection('events').countDocuments({}),
            db.collection('loas').find({ status: 'Approved' }).sort({ _id: -1 }).limit(5).toArray()
        ]);

        return res.json({
            success: true,
            stats: {
                totalMembers,
                activeLoas: activeLoasCount,
                totalEvents
            },
            recentLoas: recentLoas.map(l => ({
                id: l._id.toString(),
                discordId: l.displayName || l.discordUser || l.discordId || 'Unknown',
                reason: l.reason || 'N/A',
                startDate: l.startDate || '',
                endDate: l.endDate || '',
                status: l.status || 'Pending'
            }))
        });
    } catch (error) {
        console.error('API Dashboard error:', error);
        return res.status(500).json({ success: false, error: 'Failed to load dashboard data.' });
    }
});

app.get('/api/v1/roster', apiRequireAuth, async (req, res) => {
    try {
        const housePointsArchived = Array.isArray(res.locals.archivedPages)
            && res.locals.archivedPages.includes('house-points');
        const users = await db.collection('users').find({ suspended: { $ne: true } }).toArray();
        const members = users.map(u => ({
            discordId: u.login?.discordId || 'Unknown',
            name: u.displayName || u.discordUser || u.name || u.login?.discordId || 'Member',
            discordUser: u.discordUser || u.login?.discordId || '',
            accountType: u.accountType || 'Tired Esquire',
            department: u.department || 'General',
            shift: u.shift || 'EU',
            ...(housePointsArchived ? {} : {
                house: u.house || 'Stubo United',
                housePoints: u.housePoints || 0
            }),
            activity: u.activity || u.status || 'Active',
            hireDate: u.hireDate || '2024-01-01',
            timeInService: u.timeInService || 100,
            daysInGrade: u.daysInGrade || 30,
            weeksActivity: u.weeksActivity || 0,
            strikes: Array.isArray(u.strikes) ? u.strikes.length : (Number(u.strikes) || 0),
            attendanceChecked: Boolean(u.attendanceChecked),
            avatar: u.avatar || ''
        }));
        return res.json({ success: true, members });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to load roster.' });
    }
});

app.post('/api/v1/roster/add-user', apiRequireAuth, async (req, res) => {
    if (!hasManagementAccess(req)) {
        return res.status(403).json({ success: false, error: 'You are not authorized to add roster users.' });
    }

    const discordId = (req.body.discordId || '').toString().trim();
    const displayName = (req.body.displayName || '').toString().trim();
    const accountType = (req.body.accountType || 'Tired Esquire').toString().trim();
    const password = (req.body.password || '').toString();

    if (!discordId || !displayName) {
        return res.status(400).json({ success: false, error: 'Discord ID and Display Name are required.' });
    }
    if (password.length < 8) {
        return res.status(400).json({ success: false, error: 'Password must be at least 8 characters long.' });
    }

    try {
        const settings = await getSettings();
        const allowedRanks = (settings.ranks || []).map((rank) => rank.name);
        if (!allowedRanks.includes(accountType)) {
            return res.status(400).json({ success: false, error: 'Invalid rank specified.' });
        }
        if (GOD_ROLES.includes(accountType) && !hasGodAccess(req)) {
            return res.status(403).json({ success: false, error: 'You do not have permission to create God-level accounts.' });
        }

        const existingUser = await db.collection('users').findOne(
            { 'login.discordId': discordId },
            { projection: { _id: 1 } }
        );
        if (existingUser) {
            return res.status(409).json({ success: false, error: 'A user with that Discord ID already exists.' });
        }

        const hashedPassword = await bcrypt.hash(password, saltRounds);
        const newUser = {
            login: { discordId, password: hashedPassword },
            displayName,
            discordUser: displayName.toLowerCase().replace(/\s+/g, ''),
            accountType,
            department: 'General',
            shift: 'EU',
            house: 'Stubo United',
            status: 'Active',
            activity: 'Active',
            housePoints: 0,
            strikes: await getDeletedUserStrikes(discordId),
            hireDate: new Date().toISOString().split('T')[0],
            timeInService: 0,
            daysInGrade: 0,
            weeksActivity: 0,
            createdAt: new Date()
        };
        await db.collection('users').insertOne(newUser);
        await writeAudit(req, 'Created user account through API', `${discordId} (${accountType})`);
        return res.json({ success: true, message: `Added ${displayName} to roster.` });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to add user.' });
    }
});

app.get('/api/v1/loa', apiRequireAuth, async (req, res) => {
    try {
        const currentUserLoas = await db.collection('loas').find({ discordId: req.session.currentuser }).sort({ _id: -1 }).toArray();
        const activeLoas = await db.collection('loas').find({ status: 'Approved' }).sort({ _id: -1 }).toArray();

        return res.json({
            success: true,
            userLoas: currentUserLoas.map(l => ({
                id: l._id.toString(),
                discordId: l.displayName || l.discordUser || l.discordId,
                reason: l.reason || '',
                startDate: l.startDate || '',
                endDate: l.endDate || '',
                status: l.status || 'Pending'
            })),
            activeLoas: activeLoas.map(l => ({
                id: l._id.toString(),
                discordId: l.displayName || l.discordUser || l.discordId,
                reason: l.reason || '',
                startDate: l.startDate || '',
                endDate: l.endDate || '',
                status: l.status || 'Approved'
            }))
        });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to load LOA data.' });
    }
});

app.post('/api/v1/loa/submit', apiRequireAuth, async (req, res) => {
    const startDate = (req.body.startDate || '').toString().trim();
    const endDate = (req.body.endDate || '').toString().trim();
    const reason = (req.body.reason || '').toString().trim();

    if (!startDate || !endDate || !reason) {
        return res.status(400).json({ success: false, error: 'Start date, end date, and reason are required.' });
    }

    try {
        const loaDoc = {
            discordId: req.session.currentuser,
            startDate,
            endDate,
            reason,
            status: 'Pending',
            createdAt: new Date()
        };
        await db.collection('loas').insertOne(loaDoc);
        return res.json({ success: true, message: 'LOA submitted successfully.' });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to submit LOA.' });
    }
});

app.get('/api/v1/events', apiRequireAuth, async (req, res) => {
    try {
        const events = await db.collection('events').find({}).sort({ date: -1 }).toArray();
        return res.json({
            success: true,
            events: events.map(e => ({
                id: e._id.toString(),
                title: e.title || 'Event',
                description: e.description || '',
                date: e.date || '',
                time: e.time || '',
                location: e.location || 'Discord'
            }))
        });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to load events.' });
    }
});

app.get('/api/v1/account', apiRequireAuth, async (req, res) => {
    try {
        const userDoc = await db.collection('users').findOne({ 'login.discordId': req.session.currentuser });
        if (!userDoc) {
            return res.status(404).json({ success: false, error: 'User profile not found.' });
        }
        return res.json({
            success: true,
            user: {
                discordId: userDoc.login?.discordId || req.session.currentuser,
                name: userDoc.displayName || userDoc.discordUser || userDoc.name || req.session.currentuser,
                discordUser: userDoc.discordUser || req.session.currentuser,
                accountType: userDoc.accountType || 'Tired Esquire',
                isDeveloper: Boolean(userDoc.isDeveloper),
                avatar: userDoc.avatar || '',
                house: userDoc.house || 'Stubo United',
                shift: userDoc.shift || 'EU',
                hireDate: userDoc.hireDate || '2024-01-01',
                daysInGrade: userDoc.daysInGrade || 152,
                attendanceRate: userDoc.attendanceRate || '100%',
                housePoints: userDoc.housePoints || 0,
                strikes: Array.isArray(userDoc.strikes) ? userDoc.strikes.length : (Number(userDoc.strikes) || 0)
            }
        });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to load account profile.' });
    }
});

app.get('/api/v1/check-ins', apiRequireAuth, async (req, res) => {
    try {
        const checkIns = await db.collection('checkins').find({}).sort({ _id: -1 }).limit(20).toArray();
        return res.json({
            success: true,
            checkIns: checkIns.map(c => ({
                id: c._id.toString(),
                user: c.user || c.discordId || 'Unknown',
                notes: c.notes || '',
                date: c.date || '',
                status: c.status || 'Verified'
            }))
        });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to load check-ins.' });
    }
});

app.get('/api/v1/bingo', apiRequireAuth, async (req, res) => {
    try {
        const userDoc = await db.collection('users').findOne({ 'login.discordId': req.session.currentuser });
        const progress = userDoc?.bingoProgress || {};
        return res.json({
            success: true,
            progress,
            tiles: [
                { id: '1', title: 'Host Karaoke Night', category: 'Hosting' },
                { id: '2', title: 'Attend Staff Meeting', category: 'Attendance' },
                { id: '3', title: 'Submit 5 Check-Ins', category: 'Activity' },
                { id: '4', title: 'Assist a New Host', category: 'Community' },
                { id: '5', title: 'Clean Disciplinary Record', category: 'Conduct' },
                { id: '6', title: '50 Hours Active Time', category: 'Tenure' },
                { id: '7', title: 'Participate in Aux Battle', category: 'Event' },
                { id: '8', title: 'Zero LOA Overuse', category: 'Reliability' },
                { id: '9', title: 'Complete Staff Onboarding', category: 'Training' }
            ]
        });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to load Bingo data.' });
    }
});

app.post('/api/v1/bingo/toggle', apiRequireAuth, async (req, res) => {
    const tileId = (req.body.tileId || '').toString();
    if (!tileId) return res.status(400).json({ success: false, error: 'Tile ID required.' });

    try {
        const userDoc = await db.collection('users').findOne({ 'login.discordId': req.session.currentuser });
        const currentProgress = userDoc?.bingoProgress || {};
        const isChecked = !currentProgress[tileId];
        currentProgress[tileId] = isChecked;

        await db.collection('users').updateOne(
            { 'login.discordId': req.session.currentuser },
            { $set: { bingoProgress: currentProgress } }
        );
        return res.json({ success: true, tileId, isChecked });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to toggle Bingo tile.' });
    }
});

app.get('/api/v1/feedback', apiRequireAuth, async (req, res) => {
    try {
        const list = await db.collection('feedback').find({ discordId: req.session.currentuser }).sort({ _id: -1 }).toArray();
        return res.json({
            success: true,
            feedback: list.map(f => ({
                id: f._id.toString(),
                category: f.category || 'General',
                message: f.message || '',
                date: f.date || ''
            }))
        });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to load feedback.' });
    }
});

app.post('/api/v1/feedback/submit', apiRequireAuth, async (req, res) => {
    const category = (req.body.category || 'General').toString();
    const message = (req.body.message || '').toString().trim();
    if (!message) return res.status(400).json({ success: false, error: 'Message is required.' });

    try {
        await db.collection('feedback').insertOne({
            discordId: req.session.currentuser,
            category,
            message,
            date: new Date().toISOString().split('T')[0]
        });
        return res.json({ success: true, message: 'Feedback submitted successfully.' });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to submit feedback.' });
    }
});

app.get('/api/v1/reports', apiRequireAuth, async (req, res) => {
    try {
        const list = await db.collection('reports').find({ discordId: req.session.currentuser }).sort({ _id: -1 }).toArray();
        return res.json({
            success: true,
            reports: list.map(r => ({
                id: r._id.toString(),
                title: r.title || 'Incident Report',
                details: r.details || '',
                status: r.status || 'Under Review'
            }))
        });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to load reports.' });
    }
});

app.post('/api/v1/reports/submit', apiRequireAuth, async (req, res) => {
    const title = (req.body.title || '').toString().trim();
    const details = (req.body.details || '').toString().trim();
    if (!title || !details) return res.status(400).json({ success: false, error: 'Title and details required.' });

    try {
        await db.collection('reports').insertOne({
            discordId: req.session.currentuser,
            title,
            details,
            status: 'Under Review',
            createdAt: new Date()
        });
        return res.json({ success: true, message: 'Report submitted successfully.' });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to submit report.' });
    }
});

app.get('/api/v1/appeals', apiRequireAuth, async (req, res) => {
    try {
        const list = await db.collection('appeals').find({ discordId: req.session.currentuser }).sort({ _id: -1 }).toArray();
        return res.json({
            success: true,
            appeals: list.map(a => ({
                id: a._id.toString(),
                strikeReason: a.strikeReason || 'Strike Appeal',
                explanation: a.explanation || '',
                status: a.status || 'Pending Review'
            }))
        });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to load appeals.' });
    }
});

app.post('/api/v1/appeals/submit', apiRequireAuth, async (req, res) => {
    const strikeReason = (req.body.strikeReason || '').toString().trim();
    const explanation = (req.body.explanation || '').toString().trim();
    if (!strikeReason || !explanation) return res.status(400).json({ success: false, error: 'Fields are required.' });

    try {
        await db.collection('appeals').insertOne({
            discordId: req.session.currentuser,
            strikeReason,
            explanation,
            status: 'Pending Review',
            createdAt: new Date()
        });
        return res.json({ success: true, message: 'Strike appeal submitted.' });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to submit appeal.' });
    }
});

app.get('/api/v1/bot', apiRequireAuth, async (req, res) => {
    return res.json({
        success: true,
        botStatus: 'Online',
        guilds: [
            { id: '1', name: 'Drowsy Vocals Official', channels: [{ id: '101', name: '#announcements' }, { id: '102', name: '#general' }] }
        ]
    });
});

app.post('/api/v1/bot/announce', apiRequireAuth, async (req, res) => {
    const message = (req.body.message || '').toString().trim();
    if (!message) return res.status(400).json({ success: false, error: 'Announcement message required.' });
    return res.json({ success: true, message: 'Announcement sent to DrowsyBot.' });
});

app.get('/api/v1/guidelines', apiRequireAuth, async (req, res) => {
    return res.json({
        success: true,
        rules: [
            { section: 'Community Conduct', text: 'Be respectful, supportive, and maintain a friendly atmosphere across all voice and text stages.' },
            { section: 'Staff Responsibilities', text: 'Attend mandatory weekly meetings, log check-ins, and file LOA requests in advance.' },
            { section: 'Stage Hosting', text: 'Follow official stage hosting procedures and keep discussions safe and aligned with community guidelines.' }
        ]
    });
});

app.get('/api/v1/changelog', apiRequireAuth, async (req, res) => {
    return res.json({
        success: true,
        changelogs: CHANGELOG_ENTRIES
    });
});

app.get('/api/v1/audit-log', apiRequireAuth, async (req, res) => {
    try {
        const logs = await db.collection('audit_logs').find({}).sort({ _id: -1 }).limit(20).toArray();
        return res.json({
            success: true,
            logs: logs.map(l => ({
                id: l._id.toString(),
                user: l.user || 'System',
                action: l.action || 'Updated settings',
                timestamp: l.timestamp || new Date().toISOString()
            }))
        });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to load audit logs.' });
    }
});

app.get('/api/v1/settings', apiRequireAuth, async (req, res) => {
    try {
        const settings = await getSettings();
        return res.json({
            success: true,
            settings: {
                maintenanceMode: Boolean(settings.maintenance),
                checkInAccess: Boolean(settings.checkInAccess),
                developerAccess: Boolean(settings.developerAccess)
            }
        });
    } catch (error) {
        return res.status(500).json({ success: false, error: 'Failed to load settings.' });
    }
});


// GRACEFUL SHUTDOWN
async function shutdown(signal = 'shutdown') {
    if (shutdownPromise) return shutdownPromise;

    shuttingDown = true;
    isDatabaseReady = false;
    db = null;

    if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
    }

    shutdownPromise = (async () => {
        console.log(`${signal}: shutting down`);

        // Wait for an in-progress connection attempt to finish before closing the client.
        if (connectPromise) {
            try {
                await connectPromise;
            } catch (error) {
                console.error('Database connection shutdown error:', error.message);
            }
        }

        // Stop accepting new HTTP requests and allow active requests to finish.
        if (httpServer) {
            await new Promise((resolve) => {
                httpServer.close(() => resolve());
            });
        }

        try {
            await Promise.all(liveChangeStreams.map((stream) => stream.close()));
            liveChangeStreams = [];
            await mongoClient?.close();
        } catch (error) {
            console.error('MongoDB shutdown error:', error.message);
        } finally {
            mongoClient = null;
            process.exit(0);
        }
    })();

    return shutdownPromise;
}

// START HTTP SERVER FIRST SO A DATABASE FAILURE DOES NOT CAUSE A HOST-LEVEL 503
httpServer = http.createServer(app);
io = new Server(httpServer);

httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`Drowsy Vocals server listening on port ${PORT}`);
    connectDB();
});

process.once('SIGINT', () => {
    shutdown('SIGINT').catch((error) => {
        console.error('SIGINT shutdown failed:', error);
        process.exit(1);
    });
});

process.once('SIGTERM', () => {
    shutdown('SIGTERM').catch((error) => {
        console.error('SIGTERM shutdown failed:', error);
        process.exit(1);
    });
});

process.once('uncaughtException', (error) => {
    console.error('uncaughtException:', error);
    shutdown('uncaughtException').catch(() => process.exit(1));
});

process.once('unhandledRejection', (error) => {
    console.error('unhandledRejection:', error);
    shutdown('unhandledRejection').catch(() => process.exit(1));
});
