// 1. Importiamo le librerie
const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcrypt');
const morgan = require('morgan');       // <-- La riga che mancava!
const logger = require('./logger'); // <-- E il nostro logger

// 2. Inizializziamo l'applicazione
const app = express();
const PORT = 3000;
const USERS_FILE = path.join(__dirname, 'users.json');
const saltRounds = 10;

// 3. Configuriamo il server
app.set('view engine', 'ejs');
app.use(bodyParser.urlencoded({ extended: true }));
app.use(session({
    secret: 'una-chiave-segreta-a-caso-molto-lunga',
    resave: false,
    saveUninitialized: true,
    cookie: { secure: false }
}));

// Integriamo Morgan con lo stream di Winston
app.use(morgan('combined', { stream: logger.stream }));

// Funzioni di utilità
function readUsers(callback) {
    fs.readFile(USERS_FILE, 'utf8', (err, data) => {
        if (err) return callback(err, null);
        try { callback(null, JSON.parse(data)); } catch (e) { callback(e, null); }
    });
}
function writeUsers(users, callback) {
    fs.writeFile(USERS_FILE, JSON.stringify(users, null, 2), 'utf8', callback);
}

// Middleware
function isAuth(req, res, next) {
    if (req.session.user) return next();
    res.redirect('/');
}
function isAdmin(req, res, next) {
    if (req.session.user && req.session.user.role === 'admin') return next();
    logger.warn(`Tentativo di accesso non autorizzato alla pagina admin da parte di ${req.ip}`);
    res.status(403).send('Accesso negato.');
}

// --- ROTTE PUBBLICHE ---
app.get('/', (req, res) => {
    if (req.session.user) res.redirect('/dashboard');
    else res.render('login', { error: null });
});

app.post('/login', async (req, res) => {
    const { username, password } = req.body;
    readUsers(async (err, users) => {
        if (err) {
            logger.error(`Impossibile leggere il file users.json durante il login: ${err.message}`);
            return res.render('login', { error: 'Errore del server.' });
        }
        const user = users[username];
        if (user && user.isActive && !user.isDeleted) {
            const match = await bcrypt.compare(password, user.password);
            if (match) {
                req.session.user = { username, name: user.name, role: user.role, links: user.links };
                logger.info(`Login riuscito per l'utente: ${username}`);
                return res.redirect('/dashboard');
            }
        }
        logger.warn(`Tentativo di login fallito per l'utente: ${username}`);
        if (user && !user.isActive) {
            return res.render('login', { error: 'Questo account è stato disattivato.' });
        } else {
            return res.render('login', { error: 'Username e password non validi.' });
        }
    });
});

app.get('/logout', (req, res) => {
    req.session.destroy(() => {
        logger.info('Utente ha effettuato il logout.');
        res.redirect('/');
    });
});

// --- ROTTE PROTETTE ---
app.get('/dashboard', isAuth, (req, res) => {
    readUsers((err, users) => {
        if (err || !users[req.session.user.username]) {
            return req.session.destroy(() => res.redirect('/'));
        }
        req.session.user.links = users[req.session.user.username].links;
        res.render('dashboard', { user: req.session.user });
    });
});


// --- ROTTE AMMINISTRAZIONE ---
app.get('/admin', isAuth, isAdmin, (req, res) => {
    readUsers((err, users) => {
        if (err) {
            logger.error(`Errore nel leggere gli utenti per il pannello admin: ${err.message}`);
            return res.status(500).send("Errore nel leggere gli utenti.");
        }
        res.render('admin', { user: req.session.user, allUsers: users, message: null });
    });
});

app.get('/admin/manage-links/:username', isAuth, isAdmin, (req, res) => {
    const { username } = req.params;
    readUsers((err, users) => {
        if (err || !users[username]) {
            logger.warn(`Tentativo di gestire link per utente non esistente: ${username}`);
            return res.status(404).send('Utente non trovato.');
        }
        res.render('manage-links', {
            username: username,
            userDetails: users[username]
        });
    });
});

app.post('/admin/add-link', isAuth, isAdmin, (req, res) => {
    const { username, link_text, link_url } = req.body;
    readUsers((err, users) => {
        if (err || !users[username]) return res.status(404).send('Utente non trovato.');
        if (!users[username].links) users[username].links = [];
        users[username].links.push({ text: link_text, url: link_url });
        writeUsers(users, (err) => {
            if (err) return res.status(500).send('Errore nel salvataggio.');
            logger.info(`L'admin ${req.session.user.username} ha aggiunto un link per l'utente ${username}`);
            res.redirect(`/admin/manage-links/${username}`);
        });
    });
});

app.post('/admin/delete-link', isAuth, isAdmin, (req, res) => {
    const { username, linkIndex } = req.body;
    readUsers((err, users) => {
        if (err || !users[username]) return res.status(404).send('Utente non trovato.');
        const index = parseInt(linkIndex, 10);
        if (users[username].links && users[username].links[index]) {
            users[username].links.splice(index, 1);
        }
        writeUsers(users, (err) => {
            if (err) return res.status(500).send('Errore nel salvataggio.');
            logger.info(`L'admin ${req.session.user.username} ha eliminato un link per l'utente ${username}`);
            res.redirect(`/admin/manage-links/${username}`);
        });
    });
});

app.post('/add-user', isAuth, isAdmin, async (req, res) => {
    const { new_username, new_password, new_name } = req.body;
    const hashedPassword = await bcrypt.hash(new_password, saltRounds);

    readUsers((err, users) => {
        if (err) return res.status(500).send("Errore del server");
        if (users[new_username]) {
            return res.render('admin', { user: req.session.user, allUsers: users, message: { type: 'error', text: 'Username già esistente.' } });
        }
        users[new_username] = {
            password: hashedPassword, role: 'user', name: new_name, isActive: true, isDeleted: false, links: []
        };
        writeUsers(users, (err) => {
            if (err) return res.status(500).send("Errore del server");
            logger.info(`L'admin ${req.session.user.username} ha creato un nuovo utente: ${new_username}`);
            res.redirect('/admin');
        });
    });
});

app.post('/reset-password', isAuth, isAdmin, async (req, res) => {
    const { username, new_password } = req.body;
    const hashedPassword = await bcrypt.hash(new_password, saltRounds);
    readUsers((err, users) => {
        if (err || !users[username]) return res.status(500).send("Utente non trovato o errore.");
        users[username].password = hashedPassword;
        writeUsers(users, (err) => {
            if (err) return res.status(500).send("Errore nel salvataggio.");
            logger.info(`L'admin ${req.session.user.username} ha resettato la password per l'utente: ${username}`);
            readUsers((readErr, updatedUsers) => {
                 res.render('admin', { user: req.session.user, allUsers: updatedUsers, message: { type: 'success', text: `Password per ${username} resettata.` } });
            });
        });
    });
});

app.post('/toggle-active', isAuth, isAdmin, (req, res) => {
    const { username } = req.body;
    readUsers((err, users) => {
        if (err || !users[username] || username === 'admin') return res.status(500).send("Azione non permessa.");
        users[username].isActive = !users[username].isActive;
        writeUsers(users, (err) => {
            if (err) return res.status(500).send("Errore nel salvataggio.");
            logger.info(`L'admin ${req.session.user.username} ha cambiato lo stato di attività per l'utente: ${username}`);
            res.redirect('/admin');
        });
    });
});

app.post('/soft-delete', isAuth, isAdmin, (req, res) => {
    const { username } = req.body;
    readUsers((err, users) => {
        if (err || !users[username] || username === 'admin') return res.status(500).send("Azione non permessa.");
        users[username].isDeleted = true;
        users[username].isActive = false;
        writeUsers(users, (err) => {
            if (err) return res.status(500).send("Errore nel salvataggio.");
            logger.info(`L'admin ${req.session.user.username} ha cestinato l'utente: ${username}`);
            res.redirect('/admin');
        });
    });
});

app.post('/restore-user', isAuth, isAdmin, (req, res) => {
    const { username } = req.body;
    readUsers((err, users) => {
        if (err || !users[username]) return res.status(500).send("Utente non trovato.");
        users[username].isDeleted = false;
        writeUsers(users, (err) => {
            if (err) return res.status(500).send("Errore nel salvataggio.");
            logger.info(`L'admin ${req.session.user.username} ha ripristinato l'utente: ${username}`);
            res.redirect('/admin');
        });
    });
});

app.post('/permanent-delete', isAuth, isAdmin, (req, res) => {
    const { username } = req.body;
    readUsers((err, users) => {
        if (err || !users[username]) return res.status(500).send("Utente non trovato.");
        delete users[username];
        writeUsers(users, (err) => {
            if (err) return res.status(500).send("Errore nel salvataggio.");
            logger.warn(`L'admin ${req.session.user.username} ha ELIMINATO PERMANENTEMENTE l'utente: ${username}`);
            res.redirect('/admin');
        });
    });
});

// Avvio del server
app.listen(PORT, () => {
    logger.info(`Server avviato e in ascolto sulla porta ${PORT}`);
});