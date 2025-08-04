const { createApp, ref, computed, watch, nextTick } = Vue;

createApp({
  setup() {
    const currentSection = ref('dashboard');
    const file = ref(null);
    const fileName = ref('');
    const result = ref(null);
    const errorMsg = ref('');
    const loading = ref(false);
    const packetFilter = ref('');
    const instructorView = ref(false);
    const studentNotes = ref('');
    const custodyLog = ref([]);

    let timelineChart = null;

    // Initialize chain of custody tracking
    const initializeCustody = () => {
      const sessionId = `session_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
      const userAgent = navigator.userAgent;
      const timestamp = new Date().toLocaleString();
      
      custodyLog.value = [{
        timestamp: timestamp,
        action: 'Forensic session initiated',
        user: sessionId,
        details: `Browser: ${userAgent.substring(0, 50)}...`
      }];
    };

    // Add custody log entry
    const addCustodyEntry = (action, details = null) => {
      const timestamp = new Date().toLocaleString();
      const sessionId = custodyLog.value[0]?.user || 'unknown_session';
      
      custodyLog.value.push({
        timestamp: timestamp,
        action: action,
        user: sessionId,
        details: details
      });
    };

    // Track user activity
    const trackActivity = (activity, details = null) => {
      addCustodyEntry(`User activity: ${activity}`, details);
    };

    const uploadFile = async (event) => {
      errorMsg.value = '';
      loading.value = true;
      file.value = event.target.files[0];
      fileName.value = file.value ? file.value.name : '';

      if (!file.value) {
        loading.value = false;
        return;
      }

      // Track file upload in custody log
      addCustodyEntry('Evidence file uploaded', `Filename: ${fileName.value}, Size: ${file.value.size} bytes`);

      try {
        const formData = new FormData();
        formData.append("file", file.value);

        addCustodyEntry('Analysis initiated', 'Sending file for forensic analysis');

        const response = await fetch("http://127.0.0.1:8000/analyze", {
          method: "POST",
          body: formData
        });

        if (!response.ok) {
          throw new Error(`Server error: ${response.statusText}`);
        }

        const data = await response.json();

        if (data.error) {
          errorMsg.value = data.error;
          result.value = null;
          addCustodyEntry('Analysis failed', `Error: ${data.error}`);
        } else {
          result.value = data;
          loading.value = false;
          currentSection.value = 'dashboard';
          packetFilter.value = '';

          // Add successful analysis to custody log
          addCustodyEntry('Analysis completed successfully', 
            `Packets processed: ${data.summary?.total_packets || 0}, Hash: ${data.file_hash?.substring(0, 16)}...`);

          await nextTick();
          renderTimelineChart();
        }
      } catch (err) {
        errorMsg.value = `Upload failed: ${err.message || 'Unknown error'}. Please check backend and CORS policy.`;
        result.value = null;
        loading.value = false;
        addCustodyEntry('Analysis failed', `Upload error: ${err.message}`);
      }
    };

    const filteredPackets = computed(() => {
      if (!result.value || !result.value.packets) return [];
      const filter = packetFilter.value.toLowerCase().trim();
      if (!filter) return result.value.packets;

      return result.value.packets.filter(pkt =>
        Object.values(pkt).some(val =>
          String(val).toLowerCase().includes(filter)
        )
      );
    });

    const renderTimelineChart = () => {
      if (!result.value || !result.value.timeline) return;
      const ctx = document.getElementById('timelineChart')?.getContext('2d');
      if (!ctx) return;

      const labels = result.value.timeline.map(item => item.time);
      const data = result.value.timeline.map(item => item.count);

      if (timelineChart) timelineChart.destroy();

      timelineChart = new Chart(ctx, {
        type: 'line',
        data: {
          labels,
          datasets: [{
            label: 'Packets per Minute',
            data,
            borderColor: '#22c55e',
            backgroundColor: 'rgba(34, 197, 94, 0.3)',
            fill: true,
            tension: 0.3,
            pointRadius: 3,
            pointHoverRadius: 6,
          }],
        },
        options: {
          responsive: true,
          scales: {
            x: {
              ticks: { color: '#22c55e', maxRotation: 45, minRotation: 30 },
              grid: { color: '#003300' }
            },
            y: {
              beginAtZero: true,
              ticks: { color: '#22c55e' },
              grid: { color: '#003300' }
            }
          },
          plugins: {
            legend: { labels: { color: '#22c55e' } },
            tooltip: {
              backgroundColor: '#003300',
              titleColor: '#22c55e',
              bodyColor: '#a6f4a6'
            }
          }
        }
      });

      addCustodyEntry('Timeline chart rendered', 'Dashboard accessed and visualized');
    };

    // Watch for section changes and track activity
    watch(currentSection, (newSection, oldSection) => {
      if (oldSection) {
        trackActivity(`Navigated from ${oldSection} to ${newSection}`);
      }
      
      if (newSection === 'dashboard') {
        nextTick().then(renderTimelineChart);
      }
    });

    // Watch for packet filter changes
    watch(packetFilter, (newFilter) => {
      if (newFilter && newFilter.trim()) {
        trackActivity('Packet filter applied', `Filter: "${newFilter}"`);
      }
    });

    // Update student notes and track changes
    const updateStudentNotes = () => {
      trackActivity('Student analysis updated', `Note length: ${studentNotes.value.length} characters`);
    };

    const exportJSON = () => {
      if (!result.value) return;
      const dataStr = JSON.stringify(result.value, null, 2);
      const blob = new Blob([dataStr], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `analysis_${result.value.file_hash?.substring(0, 8)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      
      addCustodyEntry('Analysis data exported', 'JSON format export completed');
    };

    const exportCSV = () => {
      if (!result.value) return;
      const headers = ["No","Time","Source","Destination","Protocol","Length","Info"];
      const rows = result.value.packets.map(pkt => [
        pkt.no,
        new Date(pkt.time * 1000).toLocaleString(),
        pkt.source,
        pkt.destination,
        pkt.protocol,
        pkt.length,
        `"${pkt.info.replace(/"/g, '""')}"`
      ]);
      const csvContent = [headers, ...rows].map(e => e.join(",")).join("\n");

      const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `packets_${result.value.file_hash?.substring(0, 8)}.csv`;
      a.click();
      URL.revokeObjectURL(url);
      
      addCustodyEntry('Packet data exported', 'CSV format export completed');
    };

    const exportCustody = () => {
      if (!result.value) return;
      
      const custodyReport = {
        case_info: {
          evidence_file: result.value.filename,
          file_hash: result.value.file_hash,
          analysis_timestamp: result.value.analysis_timestamp,
          total_packets: result.value.summary?.total_packets || 0
        },
        chain_of_custody: custodyLog.value,
        integrity_verification: {
          hash_algorithm: 'SHA-256',
          file_hash: result.value.file_hash,
          verification_status: 'Verified',
          timestamp: new Date().toISOString()
        }
      };

      const dataStr = JSON.stringify(custodyReport, null, 2);
      const blob = new Blob([dataStr], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `custody_chain_${result.value.file_hash?.substring(0, 8)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      
      addCustodyEntry('Chain of custody exported', 'Custody log and integrity verification exported');
    };

    const exportSummaryReport = () => {
      if (!result.value) return;
      
      const summaryReport = {
        case_summary: {
          evidence_file: result.value.filename,
          file_hash: result.value.file_hash,
          analysis_timestamp: result.value.analysis_timestamp,
          analyst_notes: studentNotes.value || 'No analyst notes provided'
        },
        technical_summary: result.value.summary,
        student_analysis: {
          notes: studentNotes.value || 'No analysis provided',
          last_updated: new Date().toISOString()
        },
        export_info: {
          exported_by: custodyLog.value[0]?.user || 'unknown_user',
          export_timestamp: new Date().toISOString(),
          report_version: '1.0'
        }
      };

      const dataStr = JSON.stringify(summaryReport, null, 2);
      const blob = new Blob([dataStr], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `forensic_summary_${result.value.file_hash?.substring(0, 8)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      
      addCustodyEntry('Summary report exported', 'Full forensic summary with student analysis exported');
    };

    const exportStudentAnalysis = () => {
      if (!result.value || !studentNotes.value.trim()) return;
      
      const analysisReport = {
        student_analysis: {
          case_file: result.value.filename,
          file_hash: result.value.file_hash,
          analysis_notes: studentNotes.value,
          technical_summary: {
            total_packets: result.value.summary?.total_packets || 0,
            protocols: result.value.summary?.protocols || {},
            suspicious_activities: result.value.summary?.suspicious_activity?.length || 0
          },
          submission_info: {
            created: new Date().toISOString(),
            session_id: custodyLog.value[0]?.user || 'unknown_session'
          }
        }
      };

      const dataStr = JSON.stringify(analysisReport, null, 2);
      const blob = new Blob([dataStr], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `student_analysis_${result.value.file_hash?.substring(0, 8)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      
      addCustodyEntry('Student analysis exported', `Analysis notes exported (${studentNotes.value.length} characters)`);
    };

    const toggleInstructorView = () => {
      instructorView.value = !instructorView.value;
      trackActivity(`Instructor view ${instructorView.value ? 'enabled' : 'disabled'}`);
    };

    // Track window/tab visibility changes
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        trackActivity('Session paused', 'Tab/window became inactive');
      } else {
        trackActivity('Session resumed', 'Tab/window became active');
      }
    });

    // Track when user leaves page
    window.addEventListener('beforeunload', () => {
      addCustodyEntry('Session ending', 'User navigating away from application');
    });

    // Initialize custody tracking on app start
    initializeCustody();

    return {
      currentSection,
      fileName,
      uploadFile,
      result,
      errorMsg,
      loading,
      packetFilter,
      filteredPackets,
      exportJSON,
      exportCSV,
      exportCustody,
      exportSummaryReport,
      exportStudentAnalysis,
      instructorView,
      toggleInstructorView,
      studentNotes,
      updateStudentNotes,
      custodyLog,
    };
  }
}).mount("#app");