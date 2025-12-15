const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const db = require('./db');
const authMiddleware = require('./authMiddleware');

const app = express();
const PORT = 3000;

// Middleware to parse JSON bodies
app.use(express.json());

const SECRET_KEY = 'your_super_secret_jwt_key_98765'; 

// --- ENDPOINT 1: REGISTER (POST /friends/register) ---
app.post('/friends/register', async (req, res) => {
    const { username, password, firstName, lastName } = req.body;

    if (!username || !password || !firstName || !lastName) {
        return res.status(400).json({ message: 'Missing required fields.' });
    }

    try {
        // 1. Encrypt / Hash the password (Schema Compliance)
        const hashedPassword = await bcrypt.hash(password, 10); 

        // 2. Insert the row
        const query = `
            INSERT INTO friends (username, password, "firstName", "lastName")
            VALUES ($1, $2, $3, $4);
        `;
        await db.query(query, [username, hashedPassword, firstName, lastName]);

        // 3. Respond with 201 HTTP status code on success (Endpoint Compliance)
        return res.status(201).json({ message: 'Registration successful.' });
        
    } catch (error) {
        // Handle unique constraint violation (reusing an existing username)
        if (error.code === '23505') { 
            return res.status(409).json({ message: 'Username already exists.' });
        }
        console.error('Registration error:', error);
        return res.status(500).json({ message: 'Internal server error.' });
    }
});


// --- ENDPOINT 2: LOGIN (POST /friends/login) ---
app.post('/friends/login', async (req, res) => {
    const { username, password } = req.body;

    try {
        // 1. Check if user exists
        const result = await db.query(
            'SELECT username, password FROM friends WHERE username = $1', 
            [username]
        );
        const user = result.rows[0];

        if (!user) {
            // Respond with 404 HTTP status code
            return res.status(404).json({ message: 'User not found.' });
        }

        // 2. Compare the password
        const match = await bcrypt.compare(password, user.password);

        if (!match) {
            // Respond with 401 HTTP status code
            return res.status(401).json({ message: 'Invalid password.' });
        }

        // 3. Generate JWT
        const token = jwt.sign(
            { username: user.username }, 
            SECRET_KEY, 
            { expiresIn: '1h' }
        );

        // 4. Respond with 200 and JSON response with "token"
        return res.status(200).json({ token });
        
    } catch (error) {
        console.error('Login error:', error);
        return res.status(500).json({ message: 'Internal server error.' });
    }
});


// --- ENDPOINT 3: EDIT PROFILE (PUT /friends/edit-profile) ---
// Requires Authorization header (authMiddleware)
app.put('/friends/edit-profile', authMiddleware, async (req, res) => {
    const { username } = req.user; // Retrieved from the token by authMiddleware
    const { firstName, lastName, password } = req.body;

    let updateFields = [];
    let queryParams = [];
    let paramIndex = 1;

    // Dynamically build query for optional fields
    if (firstName) {
        updateFields.push(`"firstName" = $${paramIndex++}`);
        queryParams.push(firstName);
    }
    if (lastName) {
        updateFields.push(`"lastName" = $${paramIndex++}`);
        queryParams.push(lastName);
    }
    if (password) {
        // Password must be re-hashed before updating
        const hashedPassword = await bcrypt.hash(password, 10);
        updateFields.push(`password = $${paramIndex++}`);
        queryParams.push(hashedPassword);
    }

    if (updateFields.length === 0) {
        return res.status(400).json({ message: 'No valid fields provided for update.' });
    }

    // Append the WHERE clause parameter (username)
    queryParams.push(username); 

    const query = `
        UPDATE friends 
        SET ${updateFields.join(', ')}
        WHERE username = $${paramIndex}
    `;

    try {
        const result = await db.query(query, queryParams);
        
        if (result.rowCount === 0) {
            return res.status(404).json({ message: 'User not found for update.' });
        }
        
        // Return 200 HTTP status code on success
        return res.status(200).json({ message: 'Profile updated successfully.' });
    } catch (error) {
        console.error('Edit profile error:', error);
        return res.status(500).json({ message: 'Internal server error.' });
    }
});


// --- ENDPOINT 4: VIEW PROFILE (GET /friends/view-profile) ---
// Requires Authorization header (authMiddleware)
app.get('/friends/view-profile', authMiddleware, async (req, res) => {
    const { username } = req.user; // Retrieved from the token by authMiddleware

    try {
        const query = `
            SELECT username, "firstName", "lastName" 
            FROM friends 
            WHERE username = $1
        `;
        const result = await db.query(query, [username]);
        const profile = result.rows[0];

        if (!profile) {
            return res.status(404).json({ message: 'Profile not found.' });
        }

        // Return 200 HTTP status code and the profile properties
        return res.status(200).json(profile);
    } catch (error) {
        console.error('View profile error:', error);
        return res.status(500).json({ message: 'Internal server error.' });
    }
});


// Start the server
app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
});
