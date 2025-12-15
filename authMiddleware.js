const jwt = require('jsonwebtoken');

// **IMPORTANT: Use a secure key and store it in environment variables in production**
const SECRET_KEY = 'your_super_secret_jwt_key_98765'; 

const authMiddleware = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        // 401: Unauthorized - Missing or invalid format
        return res.status(401).json({ message: 'Authorization token required.' });
    }

    const token = authHeader.split(' ')[1];

    try {
        const decoded = jwt.verify(token, SECRET_KEY);
        // Attach the user's data (e.g., username) to the request
        req.user = decoded; 
        next();
    } catch (err) {
        // 401: Unauthorized - Invalid or expired token
        return res.status(401).json({ message: 'Invalid or expired token.' });
    }
};

module.exports = authMiddleware;