// Run: node server.js
// Requires: npm install express mongoose bcryptjs jsonwebtoken body-parser cors

const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const bodyParser = require('body-parser');
const cors = require('cors');

const app = express();
app.use(bodyParser.json());
app.use(cors());

const JWT_SECRET = 'supersecretkey';

// ------------------- MongoDB Models -------------------
mongoose.connect('mongodb://127.0.0.1:27017/social_app', { useNewUrlParser: true, useUnifiedTopology: true });

// User Schema
const userSchema = new mongoose.Schema({
    username: { type: String, required: true, unique: true },
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true }
});
userSchema.pre('save', async function(next){
    if(this.isModified('password')) this.password = await bcrypt.hash(this.password,10);
    next();
});
const User = mongoose.model('User', userSchema);

// Post Schema
const postSchema = new mongoose.Schema({
    text: String,
    author: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    likes: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
    comments: [{ text: String, author: { type: mongoose.Schema.Types.ObjectId, ref: 'User' } }],
    createdAt: { type: Date, default: Date.now }
});
const Post = mongoose.model('Post', postSchema);

// ------------------- Middleware -------------------
const authMiddleware = (req,res,next)=>{
    const token = req.headers['authorization'];
    if(!token) return res.status(401).json({error:'No token'});
    try{
        const decoded = jwt.verify(token,JWT_SECRET);
        req.user = decoded;
        next();
    }catch(err){ res.status(401).json({error:'Invalid token'}); }
}

// ------------------- Auth Routes -------------------
app.post('/signup', async (req,res)=>{
    const {username,email,password} = req.body;
    try{
        const user = new User({username,email,password});
        await user.save();
        res.json({message:'User created'});
    }catch(err){ res.status(400).json({error:err.message}); }
});

app.post('/login', async (req,res)=>{
    const {email,password} = req.body;
    const user = await User.findOne({email});
    if(!user) return res.status(400).json({error:'User not found'});
    const match = await bcrypt.compare(password,user.password);
    if(!match) return res.status(400).json({error:'Invalid password'});
    const token = jwt.sign({id:user._id,username:user.username},JWT_SECRET);
    res.json({token,user:{id:user._id,username:user.username}});
});

// ------------------- Post Routes -------------------
app.post('/posts', authMiddleware, async (req,res)=>{
    const {text} = req.body;
    const post = new Post({text,author:req.user.id});
    await post.save();
    res.json(post);
});

app.get('/posts', async (req,res)=>{
    const posts = await Post.find().populate('author','username').populate('comments.author','username');
    res.json(posts);
});

app.put('/posts/:id', authMiddleware, async (req,res)=>{
    const post = await Post.findById(req.params.id);
    if(post.author.toString()!==req.user.id) return res.status(403).json({error:'Unauthorized'});
    post.text = req.body.text || post.text;
    await post.save();
    res.json(post);
});

app.delete('/posts/:id', authMiddleware, async (req,res)=>{
    const post = await Post.findById(req.params.id);
    if(post.author.toString()!==req.user.id) return res.status(403).json({error:'Unauthorized'});
    await post.remove();
    res.json({message:'Deleted'});
});

// ------------------- Likes -------------------
app.post('/posts/:id/like', authMiddleware, async (req,res)=>{
    const post = await Post.findById(req.params.id);
    if(!post.likes.includes(req.user.id)) post.likes.push(req.user.id);
    await post.save();
    res.json(post);
});

// ------------------- Comments -------------------
app.post('/posts/:id/comment', authMiddleware, async (req,res)=>{
    const post = await Post.findById(req.params.id);
    const comment = { text:req.body.text, author:req.user.id };
    post.comments.push(comment);
    await post.save();
    res.json(post);
});

// ------------------- Start Server -------------------
app.listen(5000,()=>console.log('Server running on http://localhost:5000'));
