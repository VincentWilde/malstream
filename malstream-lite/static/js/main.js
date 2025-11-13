/**
 * Malstream-Lite - Main JavaScript
 */

// Utility: Format file size
function formatFileSize(bytes) {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return Math.round(bytes / Math.pow(k, i) * 100) / 100 + ' ' + sizes[i];
}

// Utility: Format date
function formatDate(dateString) {
    const date = new Date(dateString);
    return date.toLocaleDateString('it-IT') + ' ' + date.toLocaleTimeString('it-IT');
}

// Auto-refresh stats on dashboard (opzionale)
if (window.location.pathname === '/') {
    // Aggiorna le statistiche ogni 30 secondi
    setInterval(async () => {
        try {
            const response = await fetch('/api/stats');
            const stats = await response.json();

            // Aggiorna i valori (se gli elementi esistono)
            const statCards = document.querySelectorAll('.stat-card h3');
            if (statCards.length >= 3) {
                statCards[0].textContent = stats.total_samples;
                statCards[1].textContent = stats.total_rules;
                statCards[2].textContent = stats.total_matches;
            }
        } catch (error) {
            console.error('Errore aggiornamento stats:', error);
        }
    }, 30000);
}

// Conferma azioni pericolose
document.querySelectorAll('[data-confirm]').forEach(element => {
    element.addEventListener('click', function(e) {
        const message = this.getAttribute('data-confirm');
        if (!confirm(message)) {
            e.preventDefault();
        }
    });
});

console.log('Malstream-Lite loaded');
