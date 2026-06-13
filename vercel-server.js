const express = require('express');
const http = require('http');
const socketIo = require('socket.io');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require('helmet');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();
const server = http.createServer(app);
const io = socketIo(server, {
  cors: {
    origin: "*",
    methods: ["GET", "POST"]
  }
});

// 中间件
app.use(helmet());
app.use(cors());
app.use(express.json());

// 静态文件
app.use(express.static('public'));

// MongoDB 连接
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/rabbit-chat';

mongoose.connect(MONGODB_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true
})
.then(() => console.log('✅ MongoDB 连接成功'))
.catch(err => console.error('❌ MongoDB 连接失败:', err));

// 用户模型
const UserSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  avatar: { type: String, default: '🐰' },
  isPremium: { type: Boolean, default: false },
  premiumExpiry: { type: Date, default: null },
  encryptionLevel: { type: String, enum: ['basic', 'advanced', 'military'], default: 'basic' },
  status: { type: String, enum: ['online', 'offline'], default: 'offline' },
  lastSeen: { type: Date, default: Date.now },
  createdAt: { type: Date, default: Date.now }
});

UserSchema.pre('save', async function(next) {
  if (!this.isModified('password')) return next();
  const salt = await bcrypt.genSalt(12);
  this.password = await bcrypt.hash(this.password, salt);
  next();
});

UserSchema.methods.comparePassword = async function(candidatePassword) {
  return bcrypt.compare(candidatePassword, this.password);
};

const User = mongoose.model('User', UserSchema);

// 消息模型
const MessageSchema = new mongoose.Schema({
  sender: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  recipient: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  content: { type: String, required: true },
  encryptedContent: { type: String },
  encryptionLevel: { type: String, default: 'basic' },
  isRead: { type: Boolean, default: false },
  createdAt: { type: Date, default: Date.now }
});

const Message = mongoose.model('Message', MessageSchema);

// 认证中间件
const auth = (req, res, next) => {
  try {
    const token = req.header('Authorization')?.replace('Bearer ', '');
    if (!token) return res.status(401).json({ success: false, message: '未认证' });
    
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'default-secret-key');
    req.userId = decoded.userId;
    next();
  } catch (error) {
    res.status(401).json({ success: false, message: '认证失败' });
  }
};

// API 路由

// 注册
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, email, password } = req.body;
    
    const existingUser = await User.findOne({ $or: [{ email }, { username }] });
    if (existingUser) {
      return res.status(400).json({ success: false, message: '用户已存在' });
    }
    
    const user = new User({ username, email, password });
    await user.save();
    
    const token = jwt.sign(
      { userId: user._id, username: user.username },
      process.env.JWT_SECRET || 'default-secret-key',
      { expiresIn: '7d' }
    );
    
    res.status(201).json({
      success: true,
      token,
      user: {
        id: user._id,
        username: user.username,
        email: user.email,
        avatar: user.avatar
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// 登录
app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    
    const user = await User.findOne({ username });
    if (!user) {
      return res.status(401).json({ success: false, message: '用户名或密码错误' });
    }
    
    const isMatch = await user.comparePassword(password);
    if (!isMatch) {
      return res.status(401).json({ success: false, message: '用户名或密码错误' });
    }
    
    user.status = 'online';
    user.lastSeen = new Date();
    await user.save();
    
    const token = jwt.sign(
      { userId: user._id, username: user.username, isPremium: user.isPremium },
      process.env.JWT_SECRET || 'default-secret-key',
      { expiresIn: '7d' }
    );
    
    res.json({
      success: true,
      token,
      user: {
        id: user._id,
        username: user.username,
        email: user.email,
        avatar: user.avatar,
        isPremium: user.isPremium,
        encryptionLevel: user.encryptionLevel
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// 获取用户信息
app.get('/api/auth/me', auth, async (req, res) => {
  try {
    const user = await User.findById(req.userId).select('-password');
    res.json({ success: true, user });
  } catch (error) {
    res.status(500).json({ success: false, message: '获取用户信息失败' });
  }
});

// 发送消息
app.post('/api/messages', auth, async (req, res) => {
  try {
    const { recipientId, content, encryptionLevel = 'basic' } = req.body;
    
    const message = new Message({
      sender: req.userId,
      recipient: recipientId,
      content,
      encryptionLevel
    });
    
    await message.save();
    
    io.to(recipientId).emit('newMessage', {
      messageId: message._id,
      senderId: req.userId,
      content,
      timestamp: message.createdAt
    });
    
    res.status(201).json({
      success: true,
      message: '消息发送成功',
      data: { messageId: message._id, timestamp: message.createdAt }
    });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// 获取消息
app.get('/api/messages/:userId', auth, async (req, res) => {
  try {
    const messages = await Message.find({
      $or: [
        { sender: req.userId, recipient: req.params.userId },
        { sender: req.params.userId, recipient: req.userId }
      ]
    })
    .sort({ createdAt: 1 })
    .populate('sender', 'username avatar')
    .populate('recipient', 'username avatar');
    
    res.json({ success: true, messages });
  } catch (error) {
    res.status(500).json({ success: false, message: '获取消息失败' });
  }
});

// 升级会员
app.post('/api/premium/upgrade', auth, async (req, res) => {
  try {
    const { plan } = req.body;
    
    const user = await User.findById(req.userId);
    
    const expiryDate = new Date();
    switch(plan) {
      case 'monthly':
        expiryDate.setMonth(expiryDate.getMonth() + 1);
        break;
      case 'yearly':
        expiryDate.setFullYear(expiryDate.getFullYear() + 1);
        break;
      case 'lifetime':
        expiryDate.setFullYear(expiryDate.getFullYear() + 100);
        break;
    }
    
    user.isPremium = true;
    user.premiumExpiry = expiryDate;
    user.encryptionLevel = 'military';
    await user.save();
    
    res.json({
      success: true,
      message: '升级成功',
      premiumExpiry: expiryDate
    });
  } catch (error) {
    res.status(500).json({ success: false, message: '升级失败' });
  }
});

// 管理员接口
app.get('/api/admin/stats', async (req, res) => {
  try {
    const adminKey = req.header('X-Admin-Key');
    if (adminKey !== (process.env.ADMIN_KEY || 'admin-secret-key-2024')) {
      return res.status(403).json({ success: false, message: '无权访问' });
    }
    
    const totalUsers = await User.countDocuments();
    const premiumUsers = await User.countDocuments({ isPremium: true });
    const totalMessages = await Message.countDocuments();
    const activeUsersToday = await User.countDocuments({
      lastSeen: { $gte: new Date(Date.now() - 24*60*60*1000) }
    });
    
    res.json({
      success: true,
      stats: { totalUsers, premiumUsers, totalMessages, activeUsersToday }
    });
  } catch (error) {
    res.status(500).json({ success: false, message: '获取统计失败' });
  }
});

// Socket.io 连接
io.use(async (socket, next) => {
  try {
    const token = socket.handshake.auth.token;
    if (!token) return next(new Error('认证失败'));
    
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'default-secret-key');
    socket.userId = decoded.userId;
    socket.username = decoded.username;
    next();
  } catch (error) {
    next(new Error('认证失败'));
  }
});

io.on('connection', async (socket) => {
  console.log(`用户已连接: ${socket.username}`);
  
  socket.join(socket.userId);
  
  await User.findByIdAndUpdate(socket.userId, {
    status: 'online',
    lastSeen: new Date()
  });
  
  socket.broadcast.emit('userOnline', socket.userId);
  
  socket.on('disconnect', async () => {
    await User.findByIdAndUpdate(socket.userId, {
      status: 'offline',
      lastSeen: new Date()
    });
    socket.broadcast.emit('userOffline', socket.userId);
  });
});

// 健康检查
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date() });
});

// 所有其他路由返回 index.html
app.get('*', (req, res) => {
  res.sendFile(__dirname + '/public/index.html');
});

const PORT = process.env.PORT || 5000;
server.listen(PORT, () => {
  console.log(`🐰 兔子聊天服务器运行在端口 ${PORT}`);
});
