// LogLens charts: Chart.js rendering for single, batch and correlation views.
function renderCharts(report, phase) {
  if (!report) return;
  const cs = getComputedStyle(document.documentElement);
  const tickColor = cs.getPropertyValue('--c-text-dim').trim() || '#9ca3af';
  const gridColor = cs.getPropertyValue('--c-border').trim() || '#243049';
  const accentMid = cs.getPropertyValue('--c-accent-mid').trim() || '#3b82f6';
  const successC = cs.getPropertyValue('--c-success').trim() || '#22c55e';
  const warningC = cs.getPropertyValue('--c-warning').trim() || '#f59e0b';
  const dangerC = cs.getPropertyValue('--c-danger').trim() || '#ef4444';

  const charts = report.charts || {};
  if (!phase) {
    document.querySelectorAll('canvas[data-chart]').forEach(c => {
      const existing = Chart.getChart(c);
      if (existing) existing.destroy();
    });
  }

  const doughnutOpts = { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'bottom', labels: { color: tickColor, padding: 12 } } } };
  const barOpts = (horizontal) => ({
    indexAxis: horizontal ? 'y' : 'x',
    responsive: true,
    maintainAspectRatio: false,
    scales: {
      x: { ticks: { color: tickColor }, grid: { color: horizontal ? gridColor : 'rgba(0,0,0,0)' } },
      y: { ticks: { color: tickColor, font: { size: 11 } }, grid: { color: horizontal ? 'rgba(0,0,0,0)' : gridColor } }
    },
    plugins: { legend: { display: false } }
  });

  if (charts.status_distribution && (!phase || phase === 'doughnut')) {
    new Chart(document.getElementById('chart-status'), {
      type: 'doughnut',
      data: {
        labels: charts.status_distribution.map(d => d.label),
        datasets: [{ data: charts.status_distribution.map(d => d.value), backgroundColor: [successC, warningC, dangerC,'#b8941e','#94a3b8','#64748b','#78716c'], borderWidth: 0 }]
      },
      options: doughnutOpts
    });
  }

  if (charts.level_distribution && (!phase || phase === 'doughnut')) {
    new Chart(document.getElementById('chart-levels'), {
      type: 'doughnut',
      data: {
        labels: charts.level_distribution.map(d => d.label),
        datasets: [{ data: charts.level_distribution.map(d => d.value), backgroundColor: [successC, accentMid, warningC, dangerC,'#8b5cf6','#6b7280'], borderWidth: 0 }]
      },
      options: doughnutOpts
    });
  }

  if (charts.message_distribution && document.getElementById('chart-messages') && (!phase || phase === 'doughnut')) {
    new Chart(document.getElementById('chart-messages'), {
      type: 'doughnut',
      data: {
        labels: charts.message_distribution.map(d => d.label),
        datasets: [{ data: charts.message_distribution.map(d => d.value), backgroundColor: [successC, warningC, dangerC, accentMid,'#8b5cf6','#6366f1','#14b8a6','#ec4899'], borderWidth: 0 }]
      },
      options: doughnutOpts
    });
  }

  if (charts.method_distribution && (!phase || phase === 'doughnut')) {
    new Chart(document.getElementById('chart-methods'), {
      type: 'doughnut',
      data: {
        labels: charts.method_distribution.map(d => d.label),
        datasets: [{ data: charts.method_distribution.map(d => d.value), backgroundColor: [accentMid, successC, warningC, dangerC,'#8b5cf6','#6366f1'], borderWidth: 0 }]
      },
      options: doughnutOpts
    });
  }

  if (charts.process_distribution && (!phase || phase === 'doughnut')) {
    new Chart(document.getElementById('chart-processes'), {
      type: 'doughnut',
      data: {
        labels: charts.process_distribution.map(d => d.label),
        datasets: [{ data: charts.process_distribution.map(d => d.value), backgroundColor: [accentMid, successC, warningC, dangerC,'#8b5cf6','#6366f1','#14b8a6','#ec4899'], borderWidth: 0 }]
      },
      options: doughnutOpts
    });
  }

  if (charts.category_distribution && charts.category_distribution.length && document.getElementById('chart-categories') && (!phase || phase === 'doughnut')) {
    const catColors = [accentMid, successC, warningC, dangerC, '#8b5cf6', '#6366f1', '#14b8a6', '#ec4899', '#9ca3af', '#78716c'];
    new Chart(document.getElementById('chart-categories'), {
      type: 'doughnut',
      data: {
        labels: charts.category_distribution.map(d => d.label),
        datasets: [{ data: charts.category_distribution.map(d => d.value), backgroundColor: catColors.slice(0, charts.category_distribution.length), borderWidth: 0 }]
      },
      options: doughnutOpts
    });
  }

  if (charts.severity_distribution && charts.severity_distribution.length && document.getElementById('chart-severity-dist') && (!phase || phase === 'doughnut')) {
    const sevColors = { FATAL: dangerC, ERROR: dangerC, WARN: warningC, NOTICE: accentMid, INFO: successC, DEBUG: '#9ca3af' };
    new Chart(document.getElementById('chart-severity-dist'), {
      type: 'doughnut',
      data: {
        labels: charts.severity_distribution.map(d => d.label),
        datasets: [{ data: charts.severity_distribution.map(d => d.value), backgroundColor: charts.severity_distribution.map(d => sevColors[d.label] || '#6b7280'), borderWidth: 0 }]
      },
      options: doughnutOpts
    });
  }

  if (charts.stream_distribution && (!phase || phase === 'doughnut')) {
    new Chart(document.getElementById('chart-streams'), {
      type: 'doughnut',
      data: {
        labels: charts.stream_distribution.map(d => d.label),
        datasets: [{ data: charts.stream_distribution.map(d => d.value), backgroundColor: [accentMid, dangerC], borderWidth: 0 }]
      },
      options: doughnutOpts
    });
  }

  if (charts.hourly_timeline && (!phase || phase === 'bar')) {
    new Chart(document.getElementById('chart-timeline'), {
      type: 'bar',
      data: {
        labels: charts.hourly_timeline.map(d => d.label),
        datasets: [{ label: 'Count', data: charts.hourly_timeline.map(d => d.value), backgroundColor: accentMid, borderRadius: 4 }]
      },
      options: barOpts(false)
    });
  }

  if (charts.daily_timeline && document.getElementById('chart-daily') && (!phase || phase === 'bar')) {
    new Chart(document.getElementById('chart-daily'), {
      type: 'bar',
      data: {
        labels: charts.daily_timeline.map(d => d.label),
        datasets: [{ label: 'Count', data: charts.daily_timeline.map(d => d.value), backgroundColor: accentMid, borderRadius: 4 }]
      },
      options: barOpts(false)
    });
  }

  if (charts.top_endpoints && (!phase || phase === 'bar')) {
    new Chart(document.getElementById('chart-endpoints'), {
      type: 'bar',
      data: {
        labels: charts.top_endpoints.slice(0, 10).map(d => d.label),
        datasets: [{ data: charts.top_endpoints.slice(0, 10).map(d => d.value), backgroundColor: '#b8941e', borderRadius: 4 }]
      },
      options: barOpts(true)
    });
  }

  if (charts.top_ips && (!phase || phase === 'bar')) {
    new Chart(document.getElementById('chart-ips'), {
      type: 'bar',
      data: {
        labels: charts.top_ips.slice(0, 10).map(d => d.label),
        datasets: [{ data: charts.top_ips.slice(0, 10).map(d => d.value), backgroundColor: successC, borderRadius: 4 }]
      },
      options: barOpts(true)
    });
  }

  if (charts.top_source_ips && (!phase || phase === 'bar')) {
    new Chart(document.getElementById('chart-source-ips'), {
      type: 'bar',
      data: {
        labels: charts.top_source_ips.slice(0, 10).map(d => d.label),
        datasets: [{ data: charts.top_source_ips.slice(0, 10).map(d => d.value), backgroundColor: dangerC, borderRadius: 4 }]
      },
      options: barOpts(true)
    });
  }

  if (charts.top_targeted_users && (!phase || phase === 'bar')) {
    new Chart(document.getElementById('chart-targeted-users'), {
      type: 'bar',
      data: {
        labels: charts.top_targeted_users.slice(0, 10).map(d => d.label),
        datasets: [{ data: charts.top_targeted_users.slice(0, 10).map(d => d.value), backgroundColor: warningC, borderRadius: 4 }]
      },
      options: barOpts(true)
    });
  }

  if (charts.top_clients && (!phase || phase === 'bar')) {
    new Chart(document.getElementById('chart-clients'), {
      type: 'bar',
      data: {
        labels: charts.top_clients.slice(0, 10).map(d => d.label),
        datasets: [{ data: charts.top_clients.slice(0, 10).map(d => d.value), backgroundColor: warningC, borderRadius: 4 }]
      },
      options: barOpts(true)
    });
  }

  if (charts.top_messages && charts.top_messages.length && (!phase || phase === 'bar')) {
    new Chart(document.getElementById('chart-top-messages'), {
      type: 'bar',
      data: {
        labels: charts.top_messages.slice(0, 10).map(d => d.label),
        datasets: [{ data: charts.top_messages.slice(0, 10).map(d => d.value), backgroundColor: '#b8941e', borderRadius: 4 }]
      },
      options: barOpts(true)
    });
  }

  if (charts.top_errors && charts.top_errors.length && (!phase || phase === 'bar')) {
    new Chart(document.getElementById('chart-errors'), {
      type: 'bar',
      data: {
        labels: charts.top_errors.slice(0, 10).map(d => d.label),
        datasets: [{ data: charts.top_errors.slice(0, 10).map(d => d.value), backgroundColor: dangerC, borderRadius: 4 }]
      },
      options: barOpts(true)
    });
  }

  if (charts.auth_fail_messages && charts.auth_fail_messages.length && (!phase || phase === 'bar')) {
    new Chart(document.getElementById('chart-auth-fails'), {
      type: 'bar',
      data: {
        labels: charts.auth_fail_messages.slice(0, 10).map(d => d.label),
        datasets: [{ data: charts.auth_fail_messages.slice(0, 10).map(d => d.value), backgroundColor: dangerC, borderRadius: 4 }]
      },
      options: barOpts(true)
    });
  }

  if (charts.anomaly_types && charts.anomaly_types.length && document.getElementById('chart-anomaly-types') && (!phase || phase === 'doughnut')) {
    const anomalyColors = [dangerC, warningC, '#b8941e', accentMid, successC, '#8b5cf6', '#6366f1', '#14b8a6', '#ec4899', '#9ca3af', '#78716c'];
    new Chart(document.getElementById('chart-anomaly-types'), {
      type: 'doughnut',
      data: {
        labels: charts.anomaly_types.map(d => d.label.replace(/_/g, ' ')),
        datasets: [{ data: charts.anomaly_types.map(d => d.value), backgroundColor: anomalyColors.slice(0, charts.anomaly_types.length), borderWidth: 0 }]
      },
      options: doughnutOpts
    });
  }

  if (charts.anomaly_timeline && charts.anomaly_timeline.length && document.getElementById('chart-anomaly-timeline') && (!phase || phase === 'bar')) {
    new Chart(document.getElementById('chart-anomaly-timeline'), {
      type: 'bar',
      data: {
        labels: charts.anomaly_timeline.map(d => d.label),
        datasets: [{ label: 'Anomalies', data: charts.anomaly_timeline.map(d => d.value), backgroundColor: dangerC, borderRadius: 4 }]
      },
      options: barOpts(false)
    });
  }

  if (charts.response_time_histogram && charts.response_time_histogram.length && (!phase || phase === 'bar')) {
    new Chart(document.getElementById('chart-rt-hist'), {
      type: 'bar',
      data: {
        labels: charts.response_time_histogram.map(d => d.label),
        datasets: [{ label: 'Requests', data: charts.response_time_histogram.map(d => d.value), backgroundColor: '#b8941e', borderRadius: 4 }]
      },
      options: barOpts(false)
    });
  }

  if (charts.duration_histogram && charts.duration_histogram.length && (!phase || phase === 'bar')) {
    new Chart(document.getElementById('chart-duration-hist'), {
      type: 'bar',
      data: {
        labels: charts.duration_histogram.map(d => d.label),
        datasets: [{ label: 'Requests', data: charts.duration_histogram.map(d => d.value), backgroundColor: '#b8941e', borderRadius: 4 }]
      },
      options: barOpts(false)
    });
  }

  if (charts.bytes_distribution && charts.bytes_distribution.length && (!phase || phase === 'bar')) {
    new Chart(document.getElementById('chart-bytes'), {
      type: 'bar',
      data: {
        labels: charts.bytes_distribution.map(d => d.label),
        datasets: [{ label: 'Requests', data: charts.bytes_distribution.map(d => d.value), backgroundColor: '#94a3b8', borderRadius: 4 }]
      },
      options: barOpts(false)
    });
  }

  if (charts.rt_scatter && charts.rt_scatter.length && (!phase || phase === 'scatter')) {
    try {
      const scatterData = charts.rt_scatter.map(d => ({x: new Date(d.t.replace(' ','T')).getTime(), y: d.rt}));
      const slowVal = report.slow_threshold || 10;
      const critVal = report.critical_threshold || 30;
      new Chart(document.getElementById('chart-rt-scatter'), {
        type: 'scatter',
        data: {
          datasets: [{
            label: 'Response Time',
            data: scatterData,
            backgroundColor: scatterData.map(d => d.y > critVal ? dangerC : d.y > slowVal ? warningC : accentMid),
            pointRadius: 3,
            pointHoverRadius: 5,
          }]
        },
        options: {
          responsive: true, maintainAspectRatio: false,
          scales: {
            x: {
              type: 'linear',
              ticks: { color: tickColor, callback: (v) => new Date(v).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'}), maxTicksLimit: 10 },
              grid: { color: gridColor }
            },
            y: { title: { display: true, text: 'Response Time (s)', color: tickColor }, ticks: { color: tickColor }, grid: { color: gridColor } }
          },
          plugins: {
            legend: { display: false },
            tooltip: { callbacks: { label: (ctx) => new Date(ctx.parsed.x).toLocaleTimeString() + ' — ' + ctx.parsed.y.toFixed(3) + 's' } }
          }
        }
      });
    } catch(e) { console.error('scatter chart:', e); }
  }

  if (charts.endpoint_rt && charts.endpoint_rt.length && (!phase || phase === 'scatter')) {
    try {
      new Chart(document.getElementById('chart-endpoint-rt'), {
        type: 'bar',
        data: {
          labels: charts.endpoint_rt.map(d => d.label.length > 30 ? d.label.slice(0, 30) + '…' : d.label),
          datasets: [
            { label: 'Avg RT', data: charts.endpoint_rt.map(d => d.avg), backgroundColor: accentMid, borderRadius: 4 },
            { label: 'P95 RT', data: charts.endpoint_rt.map(d => d.p95), backgroundColor: warningC, borderRadius: 4 },
            { label: 'Max RT', data: charts.endpoint_rt.map(d => d.max), backgroundColor: dangerC, borderRadius: 4 },
          ]
        },
        options: {
          responsive: true, maintainAspectRatio: false,
          scales: {
            x: { ticks: { color: tickColor, font: { size: 10 } }, grid: { display: false } },
            y: { title: { display: true, text: 'Seconds', color: tickColor }, ticks: { color: tickColor }, grid: { color: gridColor } }
          },
          plugins: { legend: { position: 'top', labels: { color: tickColor, padding: 10, usePointStyle: true, pointStyle: 'rectRounded' } } }
        }
      });
    } catch(e) { console.error('endpoint rt chart:', e); }
  }

  if (report.upstream_timing && (!phase || phase === 'scatter')) {
    try {
      const ut = report.upstream_timing;
      const labels = ['RT (Total)', 'URT (Upstream)', 'UHT (Header)', 'UCT (Connect)'];
      const avgData = [ut.rt?.avg, ut.urt?.avg, ut.uht?.avg, ut.uct?.avg];
      const p95Data = [ut.rt?.p95, ut.urt?.p95, ut.uht?.p95, ut.uct?.p95];
      if (avgData.some(v => v != null)) {
        new Chart(document.getElementById('chart-upstream'), {
          type: 'bar',
          data: {
            labels: labels,
            datasets: [
              { label: 'Avg', data: avgData, backgroundColor: accentMid, borderRadius: 4 },
              { label: 'P95', data: p95Data, backgroundColor: warningC, borderRadius: 4 },
            ]
          },
          options: {
            responsive: true, maintainAspectRatio: false,
            scales: {
              x: { ticks: { color: tickColor }, grid: { display: false } },
              y: { title: { display: true, text: 'Seconds', color: tickColor }, ticks: { color: tickColor }, grid: { color: gridColor } }
            },
            plugins: { legend: { position: 'top', labels: { color: tickColor, padding: 10, usePointStyle: true, pointStyle: 'rectRounded' } } }
          }
        });
      }
    } catch(e) { console.error('upstream chart:', e); }
  }

  if (report.log_type === 'postgres' && (!phase || phase === 'scatter')) {
    if (charts.duration_histogram && charts.duration_histogram.length) {
      try {
        new Chart(document.getElementById('chart-pg-duration'), {
          type: 'bar',
          data: {
            labels: charts.duration_histogram.map(d => d.label),
            datasets: [{ label: 'Queries', data: charts.duration_histogram.map(d => d.value), backgroundColor: charts.duration_histogram.map(d => d.label.includes('5s') || d.label.includes('1-5s') ? dangerC : d.label.includes('1s') || d.label.includes('500ms') ? warningC : accentMid), borderRadius: 4 }]
          },
          options: { responsive: true, maintainAspectRatio: false, scales: { x: { ticks: { color: tickColor }, grid: { display: false } }, y: { title: { display: true, text: 'Count', color: tickColor }, ticks: { color: tickColor }, grid: { color: gridColor } } }, plugins: { legend: { display: false } } }
        });
      } catch(e) { console.error('pg duration chart:', e); }
    }
    if (charts.stmt_type_distribution && charts.stmt_type_distribution.length) {
      try {
        const stmtColors = { SELECT: '#d4af37', INSERT: '#22c55e', UPDATE: '#f59e0b', DELETE: '#ef4444', BEGIN: '#b8941e', COMMIT: '#b8941e', ROLLBACK: '#f97316', COPY: '#94a3b8', SET: '#64748b', CREATE: '#78716c', OTHER: '#6b7280' };
        new Chart(document.getElementById('chart-pg-stmts'), {
          type: 'doughnut',
          data: {
            labels: charts.stmt_type_distribution.map(d => d.label),
            datasets: [{ data: charts.stmt_type_distribution.map(d => d.value), backgroundColor: charts.stmt_type_distribution.map(d => stmtColors[d.label] || '#6b7280'), borderWidth: 0 }]
          },
          options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'right', labels: { color: tickColor, padding: 8, usePointStyle: true, pointStyle: 'circle', font: { size: 11 } } } } }
        });
      } catch(e) { console.error('pg stmt chart:', e); }
    }
    if (charts.top_tables && charts.top_tables.length) {
      try {
        new Chart(document.getElementById('chart-pg-tables'), {
          type: 'bar',
          data: {
            labels: charts.top_tables.map(d => d.label),
            datasets: [{ label: 'Queries', data: charts.top_tables.map(d => d.value), backgroundColor: '#b8941e', borderRadius: 4 }]
          },
          options: { indexAxis: 'y', responsive: true, maintainAspectRatio: false, scales: { x: { title: { display: true, text: 'Count', color: tickColor }, ticks: { color: tickColor }, grid: { color: gridColor } }, y: { ticks: { color: tickColor, font: { size: 10 } }, grid: { display: false } } }, plugins: { legend: { display: false } } }
        });
      } catch(e) { console.error('pg tables chart:', e); }
    }
    if (charts.top_tables_by_duration && charts.top_tables_by_duration.length) {
      try {
        new Chart(document.getElementById('chart-pg-table-duration'), {
          type: 'bar',
          data: {
            labels: charts.top_tables_by_duration.map(d => d.label),
            datasets: [{ label: 'Total Duration (ms)', data: charts.top_tables_by_duration.map(d => d.value), backgroundColor: dangerC, borderRadius: 4 }]
          },
          options: { indexAxis: 'y', responsive: true, maintainAspectRatio: false, scales: { x: { title: { display: true, text: 'ms', color: tickColor }, ticks: { color: tickColor }, grid: { color: gridColor } }, y: { ticks: { color: tickColor, font: { size: 10 } }, grid: { display: false } } }, plugins: { legend: { display: false } } }
        });
      } catch(e) { console.error('pg table duration chart:', e); }
    }
    if (charts.lock_by_hour && charts.lock_by_hour.length) {
      try {
        new Chart(document.getElementById('chart-pg-locks'), {
          type: 'bar',
          data: {
            labels: charts.lock_by_hour.map(d => d.label),
            datasets: [{ label: 'Lock Events', data: charts.lock_by_hour.map(d => d.value), backgroundColor: dangerC, borderRadius: 4 }]
          },
          options: { responsive: true, maintainAspectRatio: false, scales: { x: { ticks: { color: tickColor, maxTicksLimit: 12 }, grid: { display: false } }, y: { title: { display: true, text: 'Count', color: tickColor }, ticks: { color: tickColor }, grid: { color: gridColor } } }, plugins: { legend: { display: false } } }
        });
      } catch(e) { console.error('pg locks chart:', e); }
    }
    if (charts.autovacuum_by_table && charts.autovacuum_by_table.length) {
      try {
        new Chart(document.getElementById('chart-pg-autovac-table'), {
          type: 'bar',
          data: {
            labels: charts.autovacuum_by_table.map(d => d.label),
            datasets: [{ label: 'Autovacuum Runs', data: charts.autovacuum_by_table.map(d => d.value), backgroundColor: '#b8941e', borderRadius: 4 }]
          },
          options: { indexAxis: 'y', responsive: true, maintainAspectRatio: false, scales: { x: { title: { display: true, text: 'Count', color: tickColor }, ticks: { color: tickColor }, grid: { color: gridColor } }, y: { ticks: { color: tickColor, font: { size: 10 } }, grid: { display: false } } }, plugins: { legend: { display: false } } }
        });
      } catch(e) { console.error('pg autovac table chart:', e); }
    }
    if (charts.autovacuum_by_hour && charts.autovacuum_by_hour.length) {
      try {
        new Chart(document.getElementById('chart-pg-autovac-hour'), {
          type: 'bar',
          data: {
            labels: charts.autovacuum_by_hour.map(d => d.label),
            datasets: [{ label: 'Autovacuum Runs', data: charts.autovacuum_by_hour.map(d => d.value), backgroundColor: accentMid, borderRadius: 4 }]
          },
          options: { responsive: true, maintainAspectRatio: false, scales: { x: { ticks: { color: tickColor, maxTicksLimit: 12 }, grid: { display: false } }, y: { title: { display: true, text: 'Count', color: tickColor }, ticks: { color: tickColor }, grid: { color: gridColor } } }, plugins: { legend: { display: false } } }
        });
      } catch(e) { console.error('pg autovac hour chart:', e); }
    }
    if (charts.replication_by_hour && charts.replication_by_hour.length) {
      try {
        new Chart(document.getElementById('chart-pg-repl-hour'), {
          type: 'bar',
          data: {
            labels: charts.replication_by_hour.map(d => d.label),
            datasets: [{ label: 'Replication Events', data: charts.replication_by_hour.map(d => d.value), backgroundColor: '#60a5fa', borderRadius: 4 }]
          },
          options: { responsive: true, maintainAspectRatio: false, scales: { x: { ticks: { color: tickColor, maxTicksLimit: 12 }, grid: { display: false } }, y: { title: { display: true, text: 'Count', color: tickColor }, ticks: { color: tickColor }, grid: { color: gridColor } } }, plugins: { legend: { display: false } } }
        });
      } catch(e) { console.error('pg replication chart:', e); }
    }
  }
}

function renderBatchCharts(reports) {
  const cs = getComputedStyle(document.documentElement);
  const tickColor = cs.getPropertyValue('--c-text-dim').trim() || '#9ca3af';
  const gridColor = cs.getPropertyValue('--c-border').trim() || '#243049';
  const accentMid = cs.getPropertyValue('--c-accent-mid').trim() || '#d4af37';
  const successC = cs.getPropertyValue('--c-success').trim() || '#22c55e';
  const warningC = cs.getPropertyValue('--c-warning').trim() || '#f59e0b';
  const dangerC = cs.getPropertyValue('--c-danger').trim() || '#ef4444';

  reports.forEach((r, idx) => {
    if (!r || r.error) return;
    const charts = r.charts || {};
    const barOpts = (horizontal) => ({
      indexAxis: horizontal ? 'y' : 'x', responsive: true, maintainAspectRatio: false,
      scales: {
        x: { ticks: { color: tickColor, font: { size: 9 } }, grid: { color: horizontal ? gridColor : 'rgba(0,0,0,0)' } },
        y: { ticks: { color: tickColor, font: { size: 9 } }, grid: { color: horizontal ? 'rgba(0,0,0,0)' : gridColor } }
      },
      plugins: { legend: { display: false } }
    });
    const doughnutOpts = { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'bottom', labels: { color: tickColor, padding: 8, font: { size: 10 } } } } };

    if (charts.hourly_timeline && charts.hourly_timeline.length) {
      const el = document.getElementById('chart-batch-timeline-' + idx);
      if (el) { const ex = Chart.getChart(el); if (ex) ex.destroy(); new Chart(el, { type: 'bar', data: { labels: charts.hourly_timeline.map(d => d.label), datasets: [{ data: charts.hourly_timeline.map(d => d.value), backgroundColor: accentMid, borderRadius: 3 }] }, options: barOpts(false) }); }
    }
    if (charts.status_distribution && charts.status_distribution.length) {
      const el = document.getElementById('chart-batch-status-' + idx);
      if (el) { const ex = Chart.getChart(el); if (ex) ex.destroy(); new Chart(el, { type: 'doughnut', data: { labels: charts.status_distribution.map(d => d.label), datasets: [{ data: charts.status_distribution.map(d => d.value), backgroundColor: [successC, warningC, dangerC, '#b8941e', '#94a3b8'], borderWidth: 0 }] }, options: doughnutOpts }); }
    }
    if (charts.method_distribution && charts.method_distribution.length) {
      const el = document.getElementById('chart-batch-methods-' + idx);
      if (el) { const ex = Chart.getChart(el); if (ex) ex.destroy(); new Chart(el, { type: 'doughnut', data: { labels: charts.method_distribution.map(d => d.label), datasets: [{ data: charts.method_distribution.map(d => d.value), backgroundColor: [accentMid, successC, warningC, dangerC, '#8b5cf6'], borderWidth: 0 }] }, options: doughnutOpts }); }
    }
    if (charts.top_endpoints && charts.top_endpoints.length) {
      const el = document.getElementById('chart-batch-endpoints-' + idx);
      if (el) { const ex = Chart.getChart(el); if (ex) ex.destroy(); new Chart(el, { type: 'bar', data: { labels: charts.top_endpoints.slice(0, 8).map(d => d.label.length > 25 ? d.label.slice(0,25)+'…' : d.label), datasets: [{ data: charts.top_endpoints.slice(0, 8).map(d => d.value), backgroundColor: '#b8941e', borderRadius: 3 }] }, options: barOpts(true) }); }
    }
    if (charts.top_ips && charts.top_ips.length) {
      const el = document.getElementById('chart-batch-ips-' + idx);
      if (el) { const ex = Chart.getChart(el); if (ex) ex.destroy(); new Chart(el, { type: 'bar', data: { labels: charts.top_ips.slice(0, 8).map(d => d.label), datasets: [{ data: charts.top_ips.slice(0, 8).map(d => d.value), backgroundColor: successC, borderRadius: 3 }] }, options: barOpts(true) }); }
    }
    if (charts.level_distribution && charts.level_distribution.length) {
      const el = document.getElementById('chart-batch-levels-' + idx);
      if (el) { const ex = Chart.getChart(el); if (ex) ex.destroy(); new Chart(el, { type: 'doughnut', data: { labels: charts.level_distribution.map(d => d.label), datasets: [{ data: charts.level_distribution.map(d => d.value), backgroundColor: [successC, accentMid, warningC, dangerC, '#8b5cf6', '#6b7280'], borderWidth: 0 }] }, options: doughnutOpts }); }
    }
    if (charts.top_messages && charts.top_messages.length) {
      const el = document.getElementById('chart-batch-msgs-' + idx);
      if (el) { const ex = Chart.getChart(el); if (ex) ex.destroy(); new Chart(el, { type: 'bar', data: { labels: charts.top_messages.slice(0, 8).map(d => d.label.length > 30 ? d.label.slice(0,30)+'…' : d.label), datasets: [{ data: charts.top_messages.slice(0, 8).map(d => d.value), backgroundColor: '#b8941e', borderRadius: 3 }] }, options: barOpts(true) }); }
    }
  });
}
