"""app.py - Monitor de Rede Windows Confiável

Captura pacotes em tempo real usando Scapy, com contadores e gráficos atualizados no Streamlit a cada 0,5 segundos.
"""

import multiprocessing
from collections import Counter
import pandas as pd
from streamlit_autorefresh import st_autorefresh

import streamlit as st
from scapy.all import sniff, TCP, UDP, ICMP

# ----------------------------
# CONFIGURAÇÃO
# ----------------------------
INTERFACE_DEFAULT = r"\Device\NPF_{3558B8C3-CB8D-4F25-99EE-D2809CFB8E1D}"  # Interface Wi-Fi correta
UPDATE_INTERVAL = 0.5  # segundos

# ----------------------------
# FUNÇÃO DE CAPTURA (PROCESSO SEPARADO)
# ----------------------------

def capture_packets(queue, iface_name):
    counter = Counter()
    def process(pkt):
        if ICMP in pkt:
            counter['ICMP'] += 1
        elif TCP in pkt:
            counter['TCP'] += 1
        elif UDP in pkt:
            counter['UDP'] += 1
        else:
            counter['OUTROS'] += 1
        counter['TOTAL'] += 1
        queue.put(counter)
    sniff(iface=iface_name, prn=process, store=False)

# ----------------------------
# STREAMLIT
# ----------------------------

st.title("🔧 Monitor de Rede - Windows Confiável")

# Contadores e estado
if 'packet_counter' not in st.session_state:
    st.session_state.packet_counter = Counter()
    st.session_state.capture_process = None
    st.session_state.queue = multiprocessing.Queue()

# Mostrar estado da captura
capture_status = '🟢 A correr' if st.session_state.capture_process else '🔴 Parada'
st.write(f"Estado da captura: {capture_status}")

# Botões de controle
col1, col2 = st.columns(2)
with col1:
    if st.button("▶️ Iniciar Captura") and st.session_state.capture_process is None:
        st.session_state.capture_process = multiprocessing.Process(target=capture_packets, args=(st.session_state.queue, INTERFACE_DEFAULT))
        st.session_state.capture_process.start()
with col2:
    if st.button("⏹️ Parar Captura") and st.session_state.capture_process is not None:
        st.session_state.capture_process.terminate()
        st.session_state.capture_process = None

st.markdown("---")

# Atualizar contadores da fila
while not st.session_state.queue.empty():
    st.session_state.packet_counter = st.session_state.queue.get()

# KPIs
st.metric("Total de Pacotes", st.session_state.packet_counter.get('TOTAL',0))
st.subheader("Pacotes por Protocolo")
for proto in ['TCP','UDP','ICMP','OUTROS']:
    st.write(f"{proto}: {st.session_state.packet_counter.get(proto,0)}")

# ----------------------------
# Gráfico em tempo real
# ----------------------------
chart_area = st.empty()

data = pd.DataFrame({
    'Protocolo': ['TCP', 'UDP', 'ICMP', 'OUTROS'],
    'Pacotes': [
        st.session_state.packet_counter.get('TCP', 0),
        st.session_state.packet_counter.get('UDP', 0),
        st.session_state.packet_counter.get('ICMP', 0),
        st.session_state.packet_counter.get('OUTROS', 0)
    ]
})

chart_area.bar_chart(data.set_index('Protocolo'))

st.info("💡 Gere tráfego abrindo páginas, pingando ou transmitindo dados na interface correta.")

st_autorefresh(interval=500, key="datarefresh")