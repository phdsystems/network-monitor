const socket = io();
let trafficChart = null;
let isMonitoring = false;

const startBtn = document.getElementById('startBtn');
const stopBtn = document.getElementById('stopBtn');
const clearBtn = document.getElementById('clearBtn');
const interfaceSelect = document.getElementById('interfaceSelect');
const statusEl = document.getElementById('status');
const alertsEl = document.getElementById('alerts');
const activitiesEl = document.getElementById('activities');

// Color palette for categories
const categoryColors = {
    'Web Browsing': '#4CAF50',
    'Video Streaming': '#FF5722',
    'File Transfer': '#2196F3',
    'Email': '#FFC107',
    'Gaming': '#9C27B0',
    'Remote Access': '#00BCD4',
    'Remote Desktop': '#FF9800',
    'System': '#607D8B',
    'Other': '#795548'
};

// Initialize Chart
function initChart() {
    const ctx = document.getElementById('trafficChart').getContext('2d');
    trafficChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: [],
            datasets: [{
                data: [],
                backgroundColor: [],
                borderWidth: 2,
                borderColor: '#fff'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        padding: 15,
                        font: {
                            size: 12
                        }
                    }
                },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            const label = context.label || '';
                            const value = formatBytes(context.raw);
                            return `${label}: ${value}`;
                        }
                    }
                }
            }
        }
    });
}

// Format bytes to human readable
function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

// Update traffic chart
function updateTrafficChart(trafficData) {
    if (!trafficChart) return;
    
    const labels = [];
    const data = [];
    const colors = [];
    
    for (const [category, values] of Object.entries(trafficData)) {
        labels.push(category);
        data.push(values.received + values.sent);
        colors.push(categoryColors[category] || '#999');
    }
    
    trafficChart.data.labels = labels;
    trafficChart.data.datasets[0].data = data;
    trafficChart.data.datasets[0].backgroundColor = colors;
    trafficChart.update();
    
    // Update traffic summary
    updateTrafficSummary(trafficData);
}

// Update traffic summary
function updateTrafficSummary(trafficData) {
    const summaryEl = document.getElementById('trafficSummary');
    let html = '';
    
    for (const [category, values] of Object.entries(trafficData)) {
        const total = values.received + values.sent;
        if (total > 0) {
            html += `
                <div class="traffic-item">
                    <strong>${category}</strong>
                    <div class="value">${formatBytes(total)}</div>
                </div>
            `;
        }
    }
    
    summaryEl.innerHTML = html || '<div class="no-data">No traffic data yet</div>';
}

// Update alerts
function updateAlerts(alerts) {
    if (!alerts || alerts.length === 0) {
        alertsEl.innerHTML = '<div class="no-data">No alerts yet - your network looks good!</div>';
        return;
    }
    
    let html = '';
    alerts.reverse().forEach(alert => {
        html += `
            <div class="alert-item ${alert.type}">
                <strong>${alert.time}</strong> - ${alert.message}
            </div>
        `;
    });
    
    alertsEl.innerHTML = html;
}

// Update activities
function updateActivities(activities) {
    if (!activities || activities.length === 0) {
        activitiesEl.innerHTML = '<div class="no-data">Start monitoring to see network activity</div>';
        return;
    }
    
    let html = '';
    activities.reverse().forEach(activity => {
        html += `
            <div class="activity-item">
                <span class="activity-time">${activity.time}</span>
                <span class="activity-description">${activity.description}</span>
                <span class="activity-size">${activity.size}</span>
            </div>
        `;
    });
    
    activitiesEl.innerHTML = html;
}

// Load initial status
async function loadStatus() {
    try {
        const response = await fetch('/api/status');
        const data = await response.json();
        
        // Update interface dropdown
        if (data.interfaces && data.interfaces.length > 0) {
            interfaceSelect.innerHTML = '<option value="any">All Network Interfaces</option>';
            data.interfaces.forEach(iface => {
                if (iface !== 'lo') { // Skip loopback
                    const option = document.createElement('option');
                    option.value = iface;
                    option.textContent = iface;
                    interfaceSelect.appendChild(option);
                }
            });
        }
        
        // Update status
        updateStatus(data.monitoring);
        
        // Update data
        if (data.traffic) updateTrafficChart(data.traffic);
        if (data.alerts) updateAlerts(data.alerts);
        if (data.activities) updateActivities(data.activities);
        
    } catch (error) {
        console.error('Error loading status:', error);
    }
}

// Load network stats
async function loadNetworkStats() {
    try {
        const response = await fetch('/api/network-stats');
        const data = await response.json();
        
        document.getElementById('totalSent').textContent = data.total_sent;
        document.getElementById('totalReceived').textContent = data.total_received;
        
    } catch (error) {
        console.error('Error loading network stats:', error);
    }
}

// Update monitoring status
function updateStatus(monitoring) {
    isMonitoring = monitoring;
    
    if (monitoring) {
        statusEl.textContent = '● Monitoring Active';
        statusEl.classList.add('monitoring');
        startBtn.disabled = true;
        stopBtn.disabled = false;
    } else {
        statusEl.textContent = 'Not Monitoring';
        statusEl.classList.remove('monitoring');
        startBtn.disabled = false;
        stopBtn.disabled = true;
    }
}

// Event handlers
startBtn.addEventListener('click', () => {
    const interface = interfaceSelect.value;
    socket.emit('start_monitoring', { interface });
});

stopBtn.addEventListener('click', () => {
    socket.emit('stop_monitoring');
});

clearBtn.addEventListener('click', () => {
    if (confirm('Clear all collected data?')) {
        socket.emit('clear_data');
        if (trafficChart) {
            trafficChart.data.labels = [];
            trafficChart.data.datasets[0].data = [];
            trafficChart.update();
        }
        document.getElementById('trafficSummary').innerHTML = '<div class="no-data">No traffic data yet</div>';
        alertsEl.innerHTML = '<div class="no-data">No alerts yet - your network looks good!</div>';
        activitiesEl.innerHTML = '<div class="no-data">Start monitoring to see network activity</div>';
    }
});

// Socket event handlers
socket.on('status', (data) => {
    updateStatus(data.monitoring);
});

socket.on('update', (data) => {
    if (data.traffic) updateTrafficChart(data.traffic);
    if (data.alerts) updateAlerts(data.alerts);
    if (data.activities) updateActivities(data.activities);
});

socket.on('data_cleared', () => {
    console.log('Data cleared');
});

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    initChart();
    loadStatus();
    loadNetworkStats();
    
    // Periodically update network stats
    setInterval(loadNetworkStats, 5000);
});