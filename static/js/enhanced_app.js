const socket = io();
let trafficChart = null;
let protocolHierarchyChart = null;
let ioGraphChart = null;
let isMonitoring = false;
let cppCoreAvailable = false;

// Initialize on DOM load
document.addEventListener('DOMContentLoaded', () => {
    initializeCharts();
    loadInitialStatus();
    setupEventHandlers();
    setupTabHandlers();
});

function initializeCharts() {
    // Traffic distribution chart
    const ctx1 = document.getElementById('trafficChart').getContext('2d');
    trafficChart = new Chart(ctx1, {
        type: 'doughnut',
        data: {
            labels: [],
            datasets: [{
                data: [],
                backgroundColor: []
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'bottom' }
            }
        }
    });

    // Protocol hierarchy chart
    const ctx2 = document.getElementById('protocolHierarchyChart')?.getContext('2d');
    if (ctx2) {
        protocolHierarchyChart = new Chart(ctx2, {
            type: 'bar',
            data: {
                labels: [],
                datasets: [{
                    label: 'Bytes',
                    data: [],
                    backgroundColor: '#667eea'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: { beginAtZero: true }
                }
            }
        });
    }

    // IO Graph
    const ctx3 = document.getElementById('ioGraphChart')?.getContext('2d');
    if (ctx3) {
        ioGraphChart = new Chart(ctx3, {
            type: 'line',
            data: {
                labels: [],
                datasets: [{
                    label: 'Throughput (bytes/sec)',
                    data: [],
                    borderColor: '#667eea',
                    backgroundColor: 'rgba(102, 126, 234, 0.1)',
                    tension: 0.4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: { 
                        beginAtZero: true,
                        ticks: {
                            callback: function(value) {
                                return formatBytes(value) + '/s';
                            }
                        }
                    }
                },
                plugins: {
                    tooltip: {
                        callbacks: {
                            label: function(context) {
                                return formatBytes(context.raw) + '/s';
                            }
                        }
                    }
                }
            }
        });
    }
}

function setupEventHandlers() {
    // Start/Stop monitoring
    document.getElementById('startBtn').addEventListener('click', () => {
        const interface = document.getElementById('interfaceSelect').value;
        socket.emit('start_monitoring', { 
            interface, 
            use_cpp: cppCoreAvailable 
        });
    });

    document.getElementById('stopBtn').addEventListener('click', () => {
        socket.emit('stop_monitoring');
    });

    // Clear data
    document.getElementById('clearBtn').addEventListener('click', () => {
        if (confirm('Clear all collected data?')) {
            clearAllData();
        }
    });

    // Apply filter
    document.getElementById('applyFilterBtn')?.addEventListener('click', () => {
        const filter = document.getElementById('filterInput').value;
        applyFilter(filter);
    });

    // Stream following
    document.getElementById('followTcpBtn')?.addEventListener('click', () => {
        const streamIndex = document.getElementById('streamSelect').value;
        if (streamIndex) {
            followStream('tcp', streamIndex);
        }
    });

    document.getElementById('followHttpBtn')?.addEventListener('click', () => {
        const streamIndex = document.getElementById('streamSelect').value;
        if (streamIndex) {
            followStream('http', streamIndex);
        }
    });

    // Expert filter buttons
    document.querySelectorAll('.expert-filter').forEach(btn => {
        btn.addEventListener('click', (e) => {
            document.querySelectorAll('.expert-filter').forEach(b => b.classList.remove('active'));
            e.target.classList.add('active');
            filterExpertInfo(e.target.dataset.severity);
        });
    });
}

function setupTabHandlers() {
    document.querySelectorAll('.tab-button').forEach(button => {
        button.addEventListener('click', () => {
            const tabName = button.dataset.tab;
            
            // Update active tab button
            document.querySelectorAll('.tab-button').forEach(btn => {
                btn.classList.remove('active');
            });
            button.classList.add('active');
            
            // Show corresponding tab pane
            document.querySelectorAll('.tab-pane').forEach(pane => {
                pane.classList.remove('active');
            });
            document.getElementById(tabName).classList.add('active');
            
            // Load tab-specific data if needed
            loadTabData(tabName);
        });
    });
}

async function loadInitialStatus() {
    try {
        const response = await fetch('/api/status');
        const data = await response.json();
        
        // Update C++ core status
        cppCoreAvailable = data.cpp_core_available;
        updateCppStatus(cppCoreAvailable);
        
        // Update interfaces
        const interfaceSelect = document.getElementById('interfaceSelect');
        if (data.interfaces) {
            interfaceSelect.innerHTML = '<option value="any">All Interfaces</option>';
            data.interfaces.forEach(iface => {
                if (iface !== 'lo') {
                    const option = document.createElement('option');
                    option.value = iface;
                    option.textContent = iface;
                    interfaceSelect.appendChild(option);
                }
            });
        }
        
        // Update monitoring status
        updateMonitoringStatus(data.monitoring);
        
        // Update data
        if (data.traffic) updateTrafficChart(data.traffic);
        if (data.activities) updateActivities(data.activities);
        if (data.alerts) updateAlerts(data.alerts);
        
        // Enable/disable advanced features
        updateFeatureAvailability(data.features);
        
    } catch (error) {
        console.error('Error loading status:', error);
    }
}

function updateCppStatus(available) {
    const statusEl = document.getElementById('cppStatus');
    if (available) {
        statusEl.textContent = '✓ Wireshark C++ Core Active';
        statusEl.className = 'cpp-status available';
    } else {
        statusEl.textContent = '✗ Using Basic Mode';
        statusEl.className = 'cpp-status unavailable';
    }
}

function updateMonitoringStatus(monitoring) {
    isMonitoring = monitoring;
    const startBtn = document.getElementById('startBtn');
    const stopBtn = document.getElementById('stopBtn');
    
    if (monitoring) {
        startBtn.disabled = true;
        stopBtn.disabled = false;
    } else {
        startBtn.disabled = false;
        stopBtn.disabled = true;
    }
}

function updateFeatureAvailability(features) {
    // Disable tabs if features not available
    if (!features.stream_following) {
        document.querySelector('[data-tab="streams"]').disabled = true;
    }
    if (!features.protocol_hierarchy) {
        document.querySelector('[data-tab="hierarchy"]').disabled = true;
    }
    if (!features.conversations) {
        document.querySelector('[data-tab="conversations"]').disabled = true;
    }
    if (!features.expert_analysis) {
        document.querySelector('[data-tab="expert"]').disabled = true;
    }
    if (!features.io_graphs) {
        document.querySelector('[data-tab="io-graph"]').disabled = true;
    }
}

function updateTrafficChart(trafficData) {
    if (!trafficChart) return;
    
    const labels = [];
    const data = [];
    const colors = ['#4CAF50', '#FF5722', '#2196F3', '#FFC107', '#9C27B0', '#00BCD4', '#795548'];
    
    Object.entries(trafficData).forEach(([category, values], index) => {
        labels.push(category);
        data.push(values.received + values.sent);
    });
    
    trafficChart.data.labels = labels;
    trafficChart.data.datasets[0].data = data;
    trafficChart.data.datasets[0].backgroundColor = colors;
    trafficChart.update();
}

function updateActivities(activities) {
    const container = document.getElementById('activities');
    if (!activities || activities.length === 0) {
        container.innerHTML = '<div class="no-data">Start monitoring to see detailed packet analysis</div>';
        return;
    }
    
    let html = '';
    activities.reverse().forEach(activity => {
        html += `
            <div class="activity-item">
                <span class="packet-number">#${activity.packet_number || '-'}</span>
                <span class="activity-time">${activity.time}</span>
                <span class="activity-description">
                    ${activity.description}
                    ${activity.protocols ? `<span class="protocol-stack">[${activity.protocols}]</span>` : ''}
                </span>
                <span class="activity-category">${activity.category}</span>
                <span class="activity-size">${activity.size}</span>
            </div>
        `;
    });
    
    container.innerHTML = html;
}

function updateAlerts(alerts) {
    const container = document.getElementById('alerts');
    if (!alerts || alerts.length === 0) {
        container.innerHTML = '<div class="no-data">No expert alerts yet</div>';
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
    
    container.innerHTML = html;
}

async function loadTabData(tabName) {
    switch(tabName) {
        case 'hierarchy':
            loadProtocolHierarchy();
            break;
        case 'conversations':
            loadConversations();
            break;
        case 'streams':
            socket.emit('get_stream_list');
            break;
    }
}

async function loadProtocolHierarchy() {
    try {
        const response = await fetch('/api/protocol-hierarchy');
        const data = await response.json();
        
        if (data.error) {
            console.error(data.error);
            return;
        }
        
        // Update chart
        if (protocolHierarchyChart) {
            const protocols = Object.keys(data);
            const bytes = Object.values(data);
            
            protocolHierarchyChart.data.labels = protocols;
            protocolHierarchyChart.data.datasets[0].data = bytes;
            protocolHierarchyChart.update();
        }
        
        // Update table
        updateHierarchyTable(data);
        
    } catch (error) {
        console.error('Error loading protocol hierarchy:', error);
    }
}

async function loadConversations() {
    try {
        const response = await fetch('/api/conversations');
        const data = await response.json();
        
        if (data.error) {
            console.error(data.error);
            return;
        }
        
        updateConversationsTable(data.conversations);
        
    } catch (error) {
        console.error('Error loading conversations:', error);
    }
}

async function followStream(type, index) {
    try {
        const response = await fetch(`/api/follow-stream/${type}/${index}`);
        const data = await response.json();
        
        document.getElementById('streamContent').textContent = data.stream_data || 'No data available';
        
    } catch (error) {
        console.error('Error following stream:', error);
    }
}

async function applyFilter(filter) {
    try {
        const response = await fetch('/api/apply-filter', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ filter, type: 'display' })
        });
        
        const data = await response.json();
        if (data.success) {
            console.log('Filter applied successfully');
        } else {
            console.error('Failed to apply filter');
        }
        
    } catch (error) {
        console.error('Error applying filter:', error);
    }
}

function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function clearAllData() {
    // Clear charts
    if (trafficChart) {
        trafficChart.data.labels = [];
        trafficChart.data.datasets[0].data = [];
        trafficChart.update();
    }
    
    // Clear containers
    document.getElementById('activities').innerHTML = '<div class="no-data">Start monitoring to see detailed packet analysis</div>';
    document.getElementById('alerts').innerHTML = '<div class="no-data">No expert alerts yet</div>';
}

// Socket event handlers
socket.on('status', (data) => {
    updateMonitoringStatus(data.monitoring);
});

socket.on('advanced_update', (data) => {
    if (data.traffic) updateTrafficChart(data.traffic);
    if (data.activities) updateActivities(data.activities);
    if (data.alerts) updateAlerts(data.alerts);
    
    // Update advanced features if available
    if (data.advanced) {
        if (data.advanced.io_graph) updateIOGraph(data.advanced.io_graph);
        if (data.advanced.total_packets) {
            document.getElementById('totalPackets').textContent = data.advanced.total_packets;
        }
    }
});

socket.on('stream_list', (data) => {
    if (data.error) {
        console.error(data.error);
        return;
    }
    
    const select = document.getElementById('streamSelect');
    select.innerHTML = '<option value="">Select a stream...</option>';
    
    data.streams.forEach(stream => {
        const option = document.createElement('option');
        option.value = stream;
        option.textContent = `Stream #${stream}`;
        select.appendChild(option);
    });
});

function updateIOGraph(ioData) {
    if (!ioGraphChart) return;
    
    const times = Object.keys(ioData).sort((a, b) => parseInt(a) - parseInt(b));
    const values = times.map(t => ioData[t]);
    
    // Keep only last 60 data points
    if (times.length > 60) {
        times.splice(0, times.length - 60);
        values.splice(0, values.length - 60);
    }
    
    ioGraphChart.data.labels = times.map(t => new Date(parseInt(t) * 1000).toLocaleTimeString());
    ioGraphChart.data.datasets[0].data = values;
    ioGraphChart.update();
    
    // Update statistics
    if (values.length > 0) {
        const peak = Math.max(...values);
        const avg = values.reduce((a, b) => a + b, 0) / values.length;
        
        document.getElementById('peakThroughput').textContent = formatBytes(peak * 8) + 'ps';
        document.getElementById('avgThroughput').textContent = formatBytes(avg * 8) + 'ps';
    }
}