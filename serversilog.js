// 1. Importiamo le librerie
const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcrypt'); // NUOVO: Importiamo bcrypt

// 2. Inizializziamo l'applicazione
const app = express();
const PORT = 3000;
const USERS_FILE = path.join(__dirname, 'users.json');
const saltRounds = 10; // NUOVO: "costo" di hashing. 10 è un valore standard e sicuro.

// 3. Configuriamo il server
app.set('view engine', 'ejs');
app.use(bodyParser.urlencoded({ extended: true }));
app.use(session({
    secret: 'una-chiave-segreta-a-caso-molto-lunga',
    resave: false,
    saveUninitialized: true,
    cookie: { secure: false }
}));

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
    res.status(403).send('Accesso negato.');
}

// Rotte Pubbliche
app.get('/', (req, res) => {
    if (req.session.user) res.redirect('/dashboard');
    else res.render('login', { error: null });
});

// MODIFICATO: La rotta di login ora è asincrona per usare bcrypt.compare e aggiunto log
// MODIFICATO PER DEBUG: Sostituisci la tua rotta di login con questa
app.post('/login', async (req, res) => {
    console.log("--- NUOVO TENTATIVO DI LOGIN ---"); // Spia 1

    const { username, password } = req.body;
    console.log(`[1] Dati ricevuti dal form -> Username: ${username}, Password: ${password}`); // Spia 2

    readUsers(async (err, users) => {
        if (err) {
            console.error("[ERRORE] Impossibile leggere il file users.json", err);
            return res.render('login', { error: 'Errore del server.' });
        }
        
        const user = users[username];
        console.log(`[2] Dati dell'utente '${username}' trovati nel file ->`, user); // Spia 3

        if (user && user.isActive && !user.isDeleted) {
            console.log(`[3] L'utente è valido e attivo. Confronto la password...`);
            console.log(`    - Hash salvato: ${user.password}`); // Spia 4
            
            // Confrontiamo la password in chiaro con l'hash salvato
            const match = await bcrypt.compare(password, user.password);
            console.log(`[4] Risultato del confronto bcrypt (match): ${match}`); // Spia 5

            if (match) {
                console.log("[5] SUCCESSO! Le password corrispondono. Reindirizzamento alla dashboard.");
                // Le password corrispondono!
                req.session.user = { username, name: user.name, role: user.role, links: user.links };
                return res.redirect('/dashboard');
            }
        }
        
        // Se arriviamo qui, qualcosa è andato storto
        console.log("[5] FALLIMENTO! L'utente non esiste, la password non corrisponde o l'account non è valido.");
        if (user && !user.isActive) {
            return res.render('login', { error: 'Questo account è stato disattivato.' });
        } else {
            return res.render('login', { error: 'Username e password non validi.' });
        }
    });
});

app.get('/logout', (req, res) => {
    req.session.destroy(() => res.redirect('/'));
});

// Rotte Protette
app.get('/dashboard', isAuth, (req, res) => {
    readUsers((err, users) => {
        if (err || !users[req.session.user.username]) {
            return req.session.destroy(() => res.redirect('/'));
        }
        req.session.user.links = users[req.session.user.username].links;
        res.render('dashboard', { user: req.session.user });
    });
});


// Rotte Amministrazione
app.get('/admin', isAuth, isAdmin, (req, res) => {
    readUsers((err, users) => {
        if (err) return res.status(500).send("Errore nel leggere gli utenti.");
        res.render('admin', { user: req.session.user, allUsers: users, message: null });
    });
});

app.get('/admin/manage-links/:username', isAuth, isAdmin, (req, res) => {
    const { username } = req.params;
    readUsers((err, users) => {
        if (err || !users[username]) return res.status(404).send('Utente non trovato.');
        res.render('manage-links', { username: username, userDetails: users[username] });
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
            res.redirect(`/admin/manage-links/${username}`);
        });
    });
});

// MODIFICATO: La rotta per aggiungere utenti ora hasha la password
app.post('/add-user', isAuth, isAdmin, async (req, res) => {
    const { new_username, new_password, new_name } = req.body;
    const hashedPassword = await bcrypt.hash(new_password, saltRounds); // Hash della nuova password

    readUsers((err, users) => {
        if (err) return res.status(500).send("Errore del server");
        if (users[new_username]) {
            return res.render('admin', { user: req.session.user, allUsers: users, message: { type: 'error', text: 'Username già esistente.' } });
        }
        users[new_username] = {
            password: hashedPassword, // Salviamo la password hashata
            role: 'user', name: new_name, isActive: true, isDeleted: false, links: []
        };
        writeUsers(users, (err) => {
            if (err) return res.status(500).send("Errore del server");
            res.redirect('/admin');
        });
    });
});

// MODIFICATO: La rotta per resettare la password ora hasha la nuova password
app.post('/reset-password', isAuth, isAdmin, async (req, res) => {
    const { username, new_password } = req.body;
    const hashedPassword = await bcrypt.hash(new_password, saltRounds); // Hash della nuova password

    readUsers((err, users) => {
        if (err || !users[username]) return res.status(500).send("Utente non trovato o errore.");
        users[username].password = hashedPassword; // Salviamo la nuova password hashata
        writeUsers(users, (err) => {
            if (err) return res.status(500).send("Errore nel salvataggio.");
            readUsers((readErr, updatedUsers) => { // Rileggiamo i dati aggiornati per mostrarli
                 res.render('admin', { user: req.session.user, allUsers: updatedUsers, message: { type: 'success', text: `Password per ${username} resettata.` } });
            });
        });
    });
});

// ... resto delle rotte admin (non modificate)
app.post('/toggle-active', isAuth, isAdmin, (req, res) => { /* ... codice invariato ... */ });
app.post('/soft-delete', isAuth, isAdmin, (req, res) => { /* ... codice invariato ... */ });
app.post('/restore-user', isAuth, isAdmin, (req, res) => { /* ... codice invariato ... */ });
app.post('/permanent-delete', isAuth, isAdmin, (req, res) => { /* ... codice invariato ... */ });

// Avvio
app.listen(PORT, () => {
    console.log(`Server avviato su http://localhost:${PORT}`);
});