"""app.py - Monitor de Rede Windows Confiável

Captura pacotes em tempo real usando Scapy, com contadores e gráficos atualizados no Streamlit a cada 0,5 segundos.
Inclui gráficos temporais por protocolo.
Permite selecionar a interface de rede e protocolos a monitorar.
Inclui logs detalhados dos pacotes capturados.
"""

import multiprocessing
from collections import Counter
import pandas as pd
import time

import streamlit as st
from scapy.all import sniff, TCP, UDP, ICMP, get_if_list

# ----------------------------
# CONFIGURAÇÃO
# ----------------------------
UPDATE_INTERVAL = 0.5  # segundos

# ----------------------------
# FUNÇÃO DE CAPTURA (PROCESSO SEPARADO)
# ----------------------------
def capture_packets(queue, iface_name):
    counter = Counter()
    def process(pkt):
        if ICMP in pkt:
            counter['ICMP'] += 1
            proto = 'ICMP'
        elif TCP in pkt:
            counter['TCP'] += 1
            proto = 'TCP'
        elif UDP in pkt:
            counter['UDP'] += 1
            proto = 'UDP'
        else:
            counter['OUTROS'] += 1
            proto = 'OUTROS'
        counter['TOTAL'] += 1

        # Enviar contadores + pacote original para logs
        queue.put({'counter': counter.copy(), 'pkt_obj': pkt})
    sniff(iface=iface_name, prn=process, store=False)

# ----------------------------
# STREAMLIT
# ----------------------------
st.title("Monitor de Rede")

# Contadores e estado
if 'packet_counter' not in st.session_state:
    st.session_state.packet_counter = Counter()
    st.session_state.capture_process = None
    st.session_state.queue = multiprocessing.Queue()
if 'history' not in st.session_state:
    st.session_state.history = []
if 'packet_logs' not in st.session_state:
    st.session_state.packet_logs = []

# ----------------------------
# SELEÇÃO DE INTERFACE
# ----------------------------
interfaces = get_if_list()
iface_name = st.selectbox("Escolha a interface de rede:", interfaces)

# ----------------------------
# SELEÇÃO DE PROTOCOLOS
# ----------------------------
protocols_to_monitor = []
st.subheader("Protocolos a Monitorar")
if st.checkbox("TCP", value=True):
    protocols_to_monitor.append("TCP")
if st.checkbox("UDP", value=True):
    protocols_to_monitor.append("UDP")
if st.checkbox("ICMP", value=True):
    protocols_to_monitor.append("ICMP")
if st.checkbox("OUTROS", value=True):
    protocols_to_monitor.append("OUTROS")

# ----------------------------
# BOTÃO INICIAR/PARAR CAPTURA
# ----------------------------
if st.session_state.capture_process is None or not st.session_state.capture_process.is_alive():
    if st.button("▶️ Iniciar Captura"):
        # Reset histórico, contadores e logs
        st.session_state.packet_counter = Counter()
        st.session_state.history = []
        st.session_state.packet_logs = []

        # Limpa a fila antiga
        while not st.session_state.queue.empty():
            st.session_state.queue.get()

        st.session_state.capture_process = multiprocessing.Process(
            target=capture_packets,
            args=(st.session_state.queue, iface_name),
            daemon=True
        )
        st.session_state.capture_process.start()
        st.rerun()
else:
    if st.button("⏹️ Parar Captura"):
        st.session_state.capture_process.terminate()
        st.session_state.capture_process = None
        st.rerun()

st.markdown("---")

# ----------------------------
# KPIs + Gráfico em tempo real
# ----------------------------
placeholder = st.empty()

while st.session_state.capture_process is not None and st.session_state.capture_process.is_alive():
    # Atualizar contadores da fila
    while not st.session_state.queue.empty():
        item = st.session_state.queue.get()
        st.session_state.packet_counter = item['counter']
        pkt = item['pkt_obj']

        # Histórico cumulativo apenas dos protocolos selecionados
        hist_entry = {"tempo": time.time(), "TOTAL": st.session_state.packet_counter.get('TOTAL', 0)}
        for proto in ["TCP", "UDP", "ICMP", "OUTROS"]:
            if proto in protocols_to_monitor:
                hist_entry[proto] = st.session_state.packet_counter.get(proto, 0)
        st.session_state.history.append(hist_entry)
        st.session_state.history = st.session_state.history[-100:]

        # Logs detalhados
        proto = "OUTROS"
        sport = dport = None
        if TCP in pkt:
            proto = "TCP"
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
        elif UDP in pkt:
            proto = "UDP"
            sport = pkt[UDP].sport
            dport = pkt[UDP].dport
        elif ICMP in pkt:
            proto = "ICMP"

        log_entry = {
            "Tempo": time.time(),
            "Protocolo": proto,
            "Src": pkt.src if hasattr(pkt, "src") else "",
            "Dst": pkt.dst if hasattr(pkt, "dst") else "",
            "Sport": sport,
            "Dport": dport,
            "Tamanho (Bytes)": len(pkt)
        }
        st.session_state.packet_logs.append(log_entry)
        st.session_state.packet_logs = st.session_state.packet_logs[-5000:]

    # Atualizar layout dentro do placeholder
    with placeholder.container():
        st.metric("Total de Pacotes", st.session_state.packet_counter.get('TOTAL', 0))
        st.subheader("Pacotes por Protocolo")
        for proto in protocols_to_monitor:
            st.write(f"{proto}: {st.session_state.packet_counter.get(proto, 0)}")

        # Gráfico de barras
        data_bar = pd.DataFrame({
            'Protocolo': protocols_to_monitor,
            'Pacotes': [st.session_state.packet_counter.get(proto, 0) for proto in protocols_to_monitor]
        })
        st.bar_chart(data_bar.set_index('Protocolo'))

        # Gráfico temporal combinado
        if st.session_state.history:
            df_hist = pd.DataFrame(st.session_state.history)
            df_hist["tempo"] = df_hist["tempo"] - df_hist["tempo"].iloc[0]
            st.subheader("Gráfico temporal por protocolo")
            st.line_chart(df_hist.set_index("tempo")[protocols_to_monitor])

        # Logs detalhados
        st.subheader("Logs de Pacotes")
        if st.session_state.packet_logs:
            df_logs = pd.DataFrame(st.session_state.packet_logs)
            df_logs["Tempo"] = pd.to_datetime(df_logs["Tempo"], unit="s")
            st.dataframe(df_logs)

    time.sleep(UPDATE_INTERVAL)

# ----------------------------
# Mostrar últimos valores quando parada
# ----------------------------
if st.session_state.capture_process is None or not st.session_state.capture_process.is_alive():
    with placeholder.container():
        st.metric("Total de Pacotes", st.session_state.packet_counter.get('TOTAL', 0))
        st.subheader("Pacotes por Protocolo")
        for proto in protocols_to_monitor:
            st.write(f"{proto}: {st.session_state.packet_counter.get(proto, 0)}")

        data_bar = pd.DataFrame({
            'Protocolo': protocols_to_monitor,
            'Pacotes': [st.session_state.packet_counter.get(proto, 0) for proto in protocols_to_monitor]
        })
        st.bar_chart(data_bar.set_index('Protocolo'))

        if st.session_state.history:
            df_hist = pd.DataFrame(st.session_state.history)
            df_hist["tempo"] = df_hist["tempo"] - df_hist["tempo"].iloc[0]
            st.subheader("Gráfico temporal por protocolo")
            st.line_chart(df_hist.set_index("tempo")[protocols_to_monitor])

        # Logs detalhados
        if st.session_state.packet_logs:
            df_logs = pd.DataFrame(st.session_state.packet_logs)
            df_logs["Tempo"] = pd.to_datetime(df_logs["Tempo"], unit="s")
            st.subheader("Logs de Pacotes")
            st.dataframe(df_logs)


# ----------------------------
# EXPORTAÇÃO DE DADOS
# ----------------------------
st.markdown("---")
st.subheader("Exportar Dados")

if st.session_state.history or st.session_state.packet_logs:
    # DataFrames
    df_history = pd.DataFrame(st.session_state.history)

    df_logs = pd.DataFrame(st.session_state.packet_logs)
    # Formatar tempo de forma legível
    df_logs["Tempo"] = pd.to_datetime(df_logs["Tempo"], unit="s").dt.strftime("%Y-%m-%d %H:%M:%S")
    # Garantir que colunas estejam na ordem desejada
    df_logs = df_logs[["Tempo", "Protocolo", "Src", "Dst", "Sport", "Dport", "Tamanho (Bytes)"]]
    # Substituir valores None por string vazia
    df_logs.fillna("", inplace=True)

    col1, col2 = st.columns(2)
    with col1:
        st.download_button(
            label="Exportar histórico (CSV)",
            data=df_history.to_csv(index=False, sep=';').encode('utf-8'),
            file_name="historico_pacotes.csv",
            mime="text/csv"
        )
        st.download_button(
            label="Exportar histórico (JSON)",
            data=df_history.to_json(orient="records", indent=2).encode('utf-8'),
            file_name="historico_pacotes.json",
            mime="application/json"
        )
    with col2:
        st.download_button(
            label="Exportar logs (CSV)",
            data=df_logs.to_csv(index=False, sep=';').encode('utf-8'),
            file_name="logs_pacotes.csv",
            mime="text/csv"
        )
        st.download_button(
            label="Exportar logs (JSON)",
            data=df_logs.to_json(orient="records", indent=2).encode('utf-8'),
            file_name="logs_pacotes.json",
            mime="application/json"
        )

st.info("Gere tráfego abrindo páginas, pingando ou transmitindo dados na interface correta.")
