import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as st_sns

st.set_page_config(page_title="Data Security Dashboard", layout="wide")

st.title("🛡️ Dashboard Keamanan Big Data")
st.markdown("Monitoring aktivitas akses, deteksi anomali, dan peringatan dini (Alert) secara Real-Time.")

# Fungsi untuk memuat data
@st.cache_data
def load_data():
    df = pd.read_json('stream_events.jsonl', lines=True)
    # Buat ulang fungsi alert karena ini environment terpisah
    def security_alert(row):
        if row['risk_score'] >= 80: return 'CRITICAL'
        elif row['risk_score'] >= 60: return 'HIGH'
        elif row['risk_score'] >= 40: return 'MEDIUM'
        else: return 'LOW'
    df['alert_level'] = df.apply(security_alert, axis=1)
    return df

df = load_data()

# Membuat Metric di bagian atas
col1, col2, col3 = st.columns(3)
total_event = len(df)
critical_alerts = len(df[df['alert_level'] == 'CRITICAL'])
policy_violations = len(df[df['label'] == 'policy_violation'])

col1.metric("Total Event Dipantau", total_event)
col2.metric("Peringatan CRITICAL", critical_alerts, delta_color="inverse")
col3.metric("Pelanggaran Kebijakan", policy_violations, delta_color="inverse")

st.divider()

# Menampilkan Grafik dan Tabel Berdampingan
col_chart, col_data = st.columns([1, 1])

with col_chart:
    st.subheader("Distribusi Level Peringatan (Alert)")
    alert_counts = df['alert_level'].value_counts()
    st.bar_chart(alert_counts, color="#ff4b4b")

with col_data:
    st.subheader("Data Log Keamanan Terbaru")
    # Filter agar hanya menampilkan kolom penting yang mudah dibaca
    view_df = df[['event_time', 'user_id', 'action', 'asset_id', 'risk_score', 'alert_level']]
    st.dataframe(view_df.head(10), use_container_width=True)

st.divider()

# Filter Interaktif
st.subheader("Filter Investigasi Mendalam")
alert_filter = st.selectbox("Pilih Level Alert yang ingin diinvestigasi:", df['alert_level'].unique())
filtered_df = df[df['alert_level'] == alert_filter]
st.write(f"Menampilkan log dengan tingkat **{alert_filter}**:")
st.dataframe(filtered_df)
