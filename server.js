// Local development note: original file captured from `cat ~/wazuh-live-dashboard/server.js`
const express = require('express');
const http = require('http');
const socketIo = require('socket.io');
const { Tail } = require('tail');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const cookieParser = require('cookie-parser');

const app = express();
app.use(cors({
  origin: process.env.ALLOWED_ORIGINS ? process.env.ALLOWED_ORIGINS.split(',') : '*',
  credentials: true
}));
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(express.static('public'));

const server = http.createServer(app);
const io = socketIo(server, {
  cors: {
    origin: "*",
    methods: ["GET", "POST"]
  }
});

const LOG_FILE = '/var/log/wazuh/alerts.json';
const DEFAULT_HOME = process.env.HOME || process.env.USERPROFILE || '';

// Authentication Configuration
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-secret-key-in-production-use-strong-random-string';
const JWT_EXPIRY = process.env.JWT_EXPIRY || '24h';
const SALT_ROUNDS = 10;

// Default credentials (CHANGE THESE IN PRODUCTION!)
// In production, use environment variables or a database
const DEFAULT_USERNAME = process.env.DASHBOARD_USERNAME || 'admin';
const DEFAULT_PASSWORD_HASH = process.env.DASHBOARD_PASSWORD_HASH || 
  bcrypt.hashSync(process.env.DASHBOARD_PASSWORD || 'admin123', SALT_ROUNDS);

// Store active sessions (in production, use Redis or database)
const activeSessions = new Map();

// Authentication middleware
function authenticateToken(req, res, next) {
  const token = req.cookies.authToken || req.headers.authorization?.split(' ')[1];
  
  if (!token) {
    return res.status(401).json({ error: 'Authentication required' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    
    // Check if session is still active
    if (!activeSessions.has(decoded.sessionId)) {
      return res.status(401).json({ error: 'Session expired' });
    }
    
    next();
  } catch (err) {
    return res.status(403).json({ error: 'Invalid or expired token' });
  }
}

// Socket.IO authentication middleware
function authenticateSocket(socket, next) {
  const token = socket.handshake.auth.token || socket.handshake.headers.cookie?.split('authToken=')[1]?.split(';')[0];
  
  if (!token) {
    return next(new Error('Authentication required'));
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    
    if (!activeSessions.has(decoded.sessionId)) {
      return next(new Error('Session expired'));
    }
    
    socket.user = decoded;
    next();
  } catch (err) {
    next(new Error('Invalid or expired token'));
  }
}

const LLM_CONFIG = {
  binary: process.env.LLAMA_CLI_BIN || path.join(DEFAULT_HOME, 'models', 'deepseek', 'llama.cpp', 'build', 'bin', 'llama-cli'),
  modelPath: process.env.LLAMA_MODEL_PATH || path.join(DEFAULT_HOME, 'models', 'deepseek', 'DeepSeek-R1-Distill-Qwen-7B-Q5_K_M.gguf'),
  context: parseInt(process.env.LLAMA_CTX || '4096', 10),
  maxTokens: parseInt(process.env.LLAMA_MAX_NEW_TOKENS || '1024', 10),
  temperature: parseFloat(process.env.LLAMA_TEMP || '0.2'),
  threads: parseInt(process.env.LLAMA_THREADS || '6', 10),
  timeoutMs: parseInt(process.env.LLAMA_TIMEOUT_MS || '300000', 10),
  maxPromptChars: parseInt(process.env.LLAMA_MAX_PROMPT_CHARS || '20000', 10),
  extraArgs: (process.env.LLAMA_EXTRA_ARGS || '')
    .split(' ')
    .map(arg => arg.trim())
    .filter(Boolean),
  basePrompt:
    process.env.LLAMA_BASE_PROMPT ||
    `You are a cybersecurity AI assistant. Analyze this Wazuh alert and provide a SHORT response with:

1. A brief JSON playbook (max 10 lines):
{"alert_type":"...","severity":"...","action":"...","steps":["step1","step2"]}

2. A short Python script (max 15 lines) to remediate.

Be concise. No explanations. JSON log: {{log_payload}}`
};

// Store recent logs in memory (last 100)
let recentLogs = [];
const MAX_LOGS = 100;

console.log('========================================');
console.log('Wazuh Live Dashboard Server Starting...');
console.log('========================================');

// Check if log file exists
if (!fs.existsSync(LOG_FILE)) {
  console.error(`❌ ERROR: Log file not found: ${LOG_FILE}`);
  console.log('Creating empty log file...');
  try {
    fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });
    fs.writeFileSync(LOG_FILE, '');
    console.log('✅ Empty log file created');
  } catch (err) {
    console.error('❌ Failed to create log file:', err.message);
  }
} else {
  console.log(`✅ Log file found: ${LOG_FILE}`);

  // Try to read existing logs
  try {
    const content = fs.readFileSync(LOG_FILE, 'utf8');
    const lines = content.trim().split('\n').filter(line => line.trim());
    console.log(`📊 Found ${lines.length} existing log lines`);

    // Parse recent logs
    const parsed = [];
    for (let i = Math.max(0, lines.length - MAX_LOGS); i < lines.length; i++) {
      try {
        let jsonStr = lines[i];

        // Strip rsyslog header if present
        const ossecIndex = jsonStr.indexOf('ossec: ');
        if (ossecIndex !== -1) {
          jsonStr = jsonStr.substring(ossecIndex + 7);
        }

        const log = JSON.parse(jsonStr);
        if (log.rule) {  // Only add if it has a rule field
          parsed.push(log);
        }
      } catch (e) {
        // Skip invalid JSON lines
      }
    }

    recentLogs = parsed.reverse();
    console.log(`✅ Loaded ${recentLogs.length} valid logs into memory`);

    if (recentLogs.length > 0) {
      console.log('📝 Sample log:', JSON.stringify(recentLogs[0], null, 2).substring(0, 200));
    }
  } catch (err) {
    console.error('⚠️  Could not read existing logs:', err.message);
  }
}

// Check file permissions
try {
  const stats = fs.statSync(LOG_FILE);
  console.log(`📁 File permissions: ${stats.mode.toString(8)}`);
  console.log(`📏 File size: ${stats.size} bytes`);
} catch (err) {
  console.error('⚠️  Could not check file stats:', err.message);
}

// Watch the log file for changes
console.log('👀 Starting to watch log file...');

const tail = new Tail(LOG_FILE, {
  fromBeginning: false,
  follow: true,
  useWatchFile: true,
  fsWatchOptions: {
    interval: 1000
  }
});

let logCount = 0;

tail.on('line', (data) => {
  logCount++;
  console.log(`\n📩 New log received (#${logCount})`);
  console.log(`Raw data length: ${data.length} bytes`);

  try {
    // Extract JSON from rsyslog format: "2025-11-14T10:31:15+00:00 sns ossec: {JSON}"
    // The JSON part starts after "ossec: "
    let jsonStr = data;

    // Check if this is rsyslog format
    const ossecIndex = data.indexOf('ossec: ');
    if (ossecIndex !== -1) {
      // Extract everything after "ossec: "
      jsonStr = data.substring(ossecIndex + 7);
      console.log(`   Stripped rsyslog header`);
    }

    const log = JSON.parse(jsonStr);
    console.log(`✅ Parsed successfully`);
    console.log(`   Rule: ${log.rule?.description || 'N/A'}`);
    console.log(`   Level: ${log.rule?.level || 'N/A'}`);
    console.log(`   Agent: ${log.agent?.name || 'N/A'}`);

    // Add to recent logs
    recentLogs.unshift(log);
    if (recentLogs.length > MAX_LOGS) {
      recentLogs.pop();
    }

    // Broadcast to all connected clients
    const clientCount = io.engine.clientsCount;
    console.log(`📤 Broadcasting to ${clientCount} connected client(s)`);
    io.emit('new-log', log);

  } catch (err) {
    console.error('❌ Error parsing log:', err.message);
    console.error('   Raw data:', data.substring(0, 100));
  }
});

tail.on('error', (error) => {
  console.error('❌ Tail error:', error);
});

tail.watch();
console.log('✅ Tail watcher started');

const ANSI_ESCAPE_PATTERN = /\x1B\[[0-9;]*[mGKHF]/g;

function buildPrompt(logPayload, operatorNotes = '') {
  const sanitizedLog = logPayload?.trim() || 'No log payload supplied.';
  const promptWithLog = LLM_CONFIG.basePrompt.replace('{{log_payload}}', sanitizedLog);
  if (!operatorNotes || !operatorNotes.trim()) {
    return promptWithLog;
  }
  return `${promptWithLog}\n\nAdditional operator notes:\n${operatorNotes.trim()}`;
}

function buildArgs(prompt) {
  const args = [
    '-m',
    LLM_CONFIG.modelPath,
    '-c',
    String(LLM_CONFIG.context),
    '-n',
    String(LLM_CONFIG.maxTokens),
    '--temp',
    String(LLM_CONFIG.temperature),
    '--threads',
    String(LLM_CONFIG.threads),
    '--no-display-prompt',  // Don't echo the prompt back
    '--prompt',
    prompt
  ];

  if (LLM_CONFIG.extraArgs.length) {
    args.push(...LLM_CONFIG.extraArgs);
  }

  return args;
}

function runLocalLLM(logPayload, operatorNotes = '') {
  return new Promise((resolve, reject) => {
    const prompt = buildPrompt(logPayload, operatorNotes);
    const args = buildArgs(prompt);

    console.log('🤖 Invoking local LLM with binary:', LLM_CONFIG.binary);
    const child = spawn(LLM_CONFIG.binary, args, {
      env: process.env
    });

    let stdout = '';
    let stderr = '';

    const timeout = setTimeout(() => {
      child.kill('SIGTERM');
      reject(new Error(`LLM call timed out after ${LLM_CONFIG.timeoutMs}ms`));
    }, LLM_CONFIG.timeoutMs);

    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString();
    });

    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString();
    });

    child.on('error', (error) => {
      clearTimeout(timeout);
      reject(error);
    });

    child.on('close', (code) => {
      clearTimeout(timeout);
      if (code !== 0) {
        const errorMsg = stderr || `LLM process exited with code ${code}`;
        return reject(new Error(errorMsg));
      }

      const cleanedOutput = stdout.replace(ANSI_ESCAPE_PATTERN, '').trim();
      resolve({
        raw: stdout,
        cleaned: cleanedOutput
      });
    });
  });
}

function streamLocalLLM({ serializedPayload, operatorNotes = '', socket, requestId }) {
  return new Promise((resolve, reject) => {
    const prompt = buildPrompt(serializedPayload, operatorNotes);
    const args = buildArgs(prompt);

    console.log(`🤖 Streaming local LLM (request ${requestId}) with binary: ${LLM_CONFIG.binary}`);
    const child = spawn(LLM_CONFIG.binary, args, { env: process.env });

    let aggregatedOutput = '';
    let finished = false;
    let promptIndex = 0;
    let promptFullyConsumed = false;

    const timeout = setTimeout(() => {
      if (!finished) {
        child.kill('SIGTERM');
        const message = `LLM streaming call timed out after ${LLM_CONFIG.timeoutMs}ms`;
        socket.emit('llm-error', { requestId, error: message });
        reject(new Error(message));
      }
    }, LLM_CONFIG.timeoutMs);

    socket.emit('llm-start', { requestId });

    child.stdout.on('data', (chunk) => {
      let cleanedChunk = chunk.toString().replace(ANSI_ESCAPE_PATTERN, '');
      if (!cleanedChunk) {
        return;
      }

      if (!promptFullyConsumed) {
        let sliceIndex = 0;
        while (sliceIndex < cleanedChunk.length && !promptFullyConsumed) {
          const expectedChar = prompt[promptIndex];
          const currentChar = cleanedChunk[sliceIndex];

          if (expectedChar !== undefined && currentChar === expectedChar) {
            promptIndex += 1;
            sliceIndex += 1;
            if (promptIndex >= prompt.length) {
              promptFullyConsumed = true;
            }
          } else {
            promptFullyConsumed = true;
          }
        }
        cleanedChunk = cleanedChunk.slice(sliceIndex);
        if (cleanedChunk.length === 0) {
          return;
        }
      }

      aggregatedOutput += cleanedChunk;
      socket.emit('llm-chunk', { requestId, chunk: cleanedChunk });
    });

    child.stderr.on('data', (chunk) => {
      console.warn(`LLM stderr (${requestId}):`, chunk.toString());
    });

    child.on('error', (error) => {
      clearTimeout(timeout);
      finished = true;
      console.error('❌ LLM streaming error:', error);
      socket.emit('llm-error', { requestId, error: error.message });
      reject(error);
    });

    child.on('close', (code) => {
      clearTimeout(timeout);
      finished = true;

      if (code !== 0) {
        const message = `LLM process exited with code ${code}`;
        console.error(message);
        socket.emit('llm-error', { requestId, error: message, output: aggregatedOutput.trim() });
        return reject(new Error(message));
      }

      const finalOutput = aggregatedOutput.trim();
      socket.emit('llm-complete', { requestId, success: true, output: finalOutput });
      resolve(finalOutput);
    });
  });
}

// Authentication endpoints (must be before protected routes)
app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password are required' });
  }

  try {
    // Check credentials
    const isValidUsername = username === DEFAULT_USERNAME;
    const isValidPassword = await bcrypt.compare(password, DEFAULT_PASSWORD_HASH);

    if (!isValidUsername || !isValidPassword) {
      return res.status(401).json({ error: 'Invalid username or password' });
    }

    // Create session
    const sessionId = `session-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
    const token = jwt.sign(
      { 
        username: username,
        sessionId: sessionId,
        iat: Math.floor(Date.now() / 1000)
      },
      JWT_SECRET,
      { expiresIn: JWT_EXPIRY }
    );

    // Store session
    activeSessions.set(sessionId, {
      username,
      createdAt: Date.now(),
      lastActivity: Date.now()
    });

    // Set HTTP-only cookie
    res.cookie('authToken', token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      maxAge: 24 * 60 * 60 * 1000 // 24 hours
    });

    console.log(`✅ User ${username} logged in successfully (session: ${sessionId})`);

    res.json({ 
      success: true, 
      message: 'Login successful',
      username: username
    });
  } catch (error) {
    console.error('❌ Login error:', error);
    res.status(500).json({ error: 'Internal server error during login' });
  }
});

app.post('/api/auth/logout', authenticateToken, (req, res) => {
  const sessionId = req.user.sessionId;
  
  if (sessionId && activeSessions.has(sessionId)) {
    activeSessions.delete(sessionId);
    console.log(`✅ User ${req.user.username} logged out (session: ${sessionId})`);
  }

  res.clearCookie('authToken');
  res.json({ success: true, message: 'Logout successful' });
});

app.get('/api/auth/verify', authenticateToken, (req, res) => {
  res.json({ 
    authenticated: true, 
    username: req.user.username 
  });
});

// Socket.io authentication middleware
io.use(authenticateSocket);

// Socket.io connection
io.on('connection', (socket) => {
  console.log(`\n🔌 New authenticated client connected! ID: ${socket.id} (user: ${socket.user.username})`);
  console.log(`   Total clients: ${io.engine.clientsCount}`);

  // Update session activity
  if (socket.user.sessionId && activeSessions.has(socket.user.sessionId)) {
    activeSessions.get(socket.user.sessionId).lastActivity = Date.now();
  }

  // Send recent logs to newly connected client
  console.log(`📤 Sending ${recentLogs.length} initial logs to client ${socket.id}`);
  socket.emit('initial-logs', recentLogs);

  socket.on('disconnect', () => {
    console.log(`🔌 Client disconnected: ${socket.id}`);
    console.log(`   Remaining clients: ${io.engine.clientsCount}`);
  });

  socket.on('error', (error) => {
    console.error(`❌ Socket error for ${socket.id}:`, error);
  });

  socket.on('llm-run', async (payload = {}) => {
    // Update session activity
    if (socket.user.sessionId && activeSessions.has(socket.user.sessionId)) {
      activeSessions.get(socket.user.sessionId).lastActivity = Date.now();
    }

    const { requestId, logPayload, instructions } = payload;

    if (!requestId) {
      return socket.emit('llm-error', { requestId: null, error: 'requestId is required' });
    }

    if (!logPayload || (typeof logPayload === 'string' && !logPayload.trim())) {
      return socket.emit('llm-error', { requestId, error: 'logPayload is required and cannot be empty.' });
    }

    const serializedPayload =
      typeof logPayload === 'string' ? logPayload : JSON.stringify(logPayload, null, 2);

    if (serializedPayload.length > LLM_CONFIG.maxPromptChars) {
      return socket.emit('llm-error', {
        requestId,
        error: `Log payload exceeds the maximum allowed length of ${LLM_CONFIG.maxPromptChars} characters.`
      });
    }

    try {
      await streamLocalLLM({
        serializedPayload,
        operatorNotes: instructions,
        socket,
        requestId
      });
    } catch (error) {
      socket.emit('llm-error', {
        requestId,
        error: error.message || 'Failed to retrieve response from local LLM.'
      });
    }
  });
});

// Protected API endpoints
app.get('/api/logs', authenticateToken, (req, res) => {
  console.log(`📊 API request for logs from ${req.ip} (user: ${req.user.username})`);
  res.json({
    count: recentLogs.length,
    logs: recentLogs
  });
});

// Health check endpoint (protected)
app.get('/api/health', authenticateToken, (req, res) => {
  res.json({
    status: 'ok',
    logFile: LOG_FILE,
    logsInMemory: recentLogs.length,
    connectedClients: io.engine.clientsCount,
    fileExists: fs.existsSync(LOG_FILE),
    authenticatedUser: req.user.username
  });
});

app.post('/api/llm/run', authenticateToken, async (req, res) => {
  const { logPayload, instructions } = req.body || {};

  if (!logPayload || (typeof logPayload === 'string' && !logPayload.trim())) {
    return res.status(400).json({
      error: 'logPayload is required and cannot be empty.'
    });
  }

  const serializedPayload =
    typeof logPayload === 'string' ? logPayload : JSON.stringify(logPayload, null, 2);

  if (serializedPayload.length > LLM_CONFIG.maxPromptChars) {
    return res.status(413).json({
      error: `Log payload exceeds the maximum allowed length of ${LLM_CONFIG.maxPromptChars} characters.`
    });
  }

  try {
    const result = await runLocalLLM(serializedPayload, instructions);
    res.json({
      output: result.cleaned,
      rawOutput: result.raw
    });
  } catch (error) {
    console.error('❌ LLM invocation error:', error.message);
    res.status(500).json({
      error: 'Failed to retrieve response from local LLM.',
      details: error.message
    });
  }
});

const PORT = process.env.PORT || 3000;
const HOST = '0.0.0.0';  // Listen on all interfaces

server.listen(PORT, HOST, () => {
  console.log('\n========================================');
  console.log('✅ SERVER STARTED SUCCESSFULLY');
  console.log('========================================');
  console.log(`🌐 Server running on: http://0.0.0.0:${PORT}`);
  console.log(`📊 Dashboard URL: http://YOUR_SERVER_IP:${PORT}`);
  console.log(`📂 Watching: ${LOG_FILE}`);
  console.log(`💾 Logs in memory: ${recentLogs.length}`);
  console.log('\n📝 Waiting for new logs...');
  console.log('   (Trigger some events in Wazuh to see them here)');
  console.log('\n🔍 Debug URLs:');
  console.log(`   Health: http://YOUR_SERVER_IP:${PORT}/api/health`);
  console.log(`   Logs API: http://YOUR_SERVER_IP:${PORT}/api/logs`);
  console.log('========================================\n');
});

// Handle graceful shutdown
process.on('SIGINT', () => {
  console.log('\n\n🛑 Shutting down gracefully...');
  tail.unwatch();
  server.close(() => {
    console.log('✅ Server closed');
    process.exit(0);
  });
});

// Handle uncaught errors
process.on('uncaughtException', (error) => {
  console.error('❌ Uncaught Exception:', error);
});

process.on('unhandledRejection', (error) => {
  console.error('❌ Unhandled Rejection:', error);
});
