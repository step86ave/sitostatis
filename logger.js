const winston = require('winston');
const DailyRotateFile = require('winston-daily-rotate-file');
const path = require('path');

// Definiamo il formato personalizzato per i nostri log
const logFormat = winston.format.combine(
    winston.format.timestamp({ format: 'YYYY-MM-DD HH:mm:ss' }),
    winston.format.printf(info => `${info.timestamp} ${info.level}: ${info.message}`)
);

// Creiamo il logger principale
const logger = winston.createLogger({
    format: logFormat,
    transports: [
        // Transport 1: Scrive tutti i log con livello 'error' nel file `error-YYYY-MM-DD.log`
        new DailyRotateFile({
            filename: path.join(__dirname, 'logs', 'error-%DATE%.log'),
            level: 'error',
            datePattern: 'YYYY-MM-DD',
            zippedArchive: true,
            maxSize: '20m',
            maxFiles: '14d'
        }),
        // Transport 2: Scrive tutti i log (di ogni livello) nel file `combined-YYYY-MM-DD.log`
        new DailyRotateFile({
            filename: path.join(__dirname, 'logs', 'combined-%DATE%.log'),
            level: 'info', // 'info' cattura info, warn, e error
            datePattern: 'YYYY-MM-DD',
            zippedArchive: true,
            maxSize: '20m',
            maxFiles: '14d'
        }),
        // Transport 3: Mostra i log anche nella console del terminale (utile per lo sviluppo)
        new winston.transports.Console({
            format: winston.format.combine(
                winston.format.colorize(), // Aggiunge i colori
                logFormat
            )
        })
    ],
    exitOnError: false, // Non terminare l'applicazione in caso di errore di logging
});

// Creiamo uno "stream" che Morgan userà per passare i log delle richieste HTTP a Winston
logger.stream = {
    write: function(message, encoding) {
        // Rimuoviamo il carattere "a capo" finale aggiunto da Morgan
        logger.info(message.trim());
    },
};

module.exports = logger;