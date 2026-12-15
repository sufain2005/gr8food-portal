# 🍴 gr8food portal

> **Artisan Dining & Fast Delivery Platform**  
> A full-stack food ordering and operations management system featuring an interactive customer menu, cart, server-verified delivery pricing, and an administrative kitchen dashboard.

---

## 🌟 Overview

* **Customer Portal**: Browse dishes, manage orders, calculate delivery fees, and track live kitchen preparation.
* **Admin Dashboard**: Manage menu items and stock, accept/reject orders, track revenue, and view customer directory records.

---

## 🔒 Security

* **Token-Based Login (`JWT`)**: Signing in issues a short-lived HS256 JSON Web Token signed with `JWT_SECRET`. Protected frontend requests send `Authorization: Bearer <token>` and the server verifies the signature on every protected route.
* **Password Hashing (`bcryptjs`)**: Passwords (minimum 8 characters) are salted and hashed with bcrypt (cost factor 12) on registration and password updates, and verified with `bcrypt.compare` on login and emergency unlock.
* **Role & Ownership Checks**: Admin endpoints enforce `req.user.role === 'admin'` from the verified token (`requireAdminAuth`), while customer order and profile endpoints (`requireAuth`) restrict access to the authenticated user's own records.
* **Server-Side Pricing**: Order subtotals, delivery fees, and grand totals are computed on the server from authoritative menu prices and delivery distance rather than trusting client-submitted totals.

---

## 🚀 Tech Stack

* **Frontend**: Vanilla HTML5, CSS3, JavaScript (ES6+)
* **Backend**: Node.js, Express.js, `jsonwebtoken`, `bcryptjs`
* **Storage**: Local JSON store (`backend/data/gr8food_db.json`, gitignored) or PostgreSQL via `DATABASE_URL`
* **Deployment**: Hosted on Render

---

## 💻 Running Locally

### 1. Install Backend Dependencies
```bash
cd backend
npm install
```

### 2. Configure Environment Variables
Set the following in `backend/.env` (and in Render's **Environment** settings for deployment):
```env
PORT=5000
JWT_SECRET=your_long_random_secret_here
ADMIN_INIT_PASSWORD=your_strong_admin_password
```

### 3. Start the Server
```bash
npm start
```
Visit `http://localhost:5000` in your browser.
