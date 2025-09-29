"""app.py - Monitor de Rede Windows Confiável

Captura pacotes em tempo real usando Scapy, com contadores e gráficos atualizados no Streamlit a cada 0,5 segundos.
Inclui gráficos temporais por protocolo.
Permite selecionar a interface de rede e protocolos a monitorar.
Inclui logs detalhados dos pacotes capturados.
"""

import multiprocessing
from collections import Counter
import pandas as pd
import plotly.express as px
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
    # Receber filtros do processo principal
    import os
    import json
    filter_path = f"filters_{os.getpid()}.json"
    if os.path.exists(filter_path):
        with open(filter_path, "r") as f:
            filters = json.load(f)
    else:
        filters = {}

    def match_filters(pkt):
        # IP
        src_ip = getattr(pkt, 'src', None)
        dst_ip = getattr(pkt, 'dst', None)
        # Portas
        sport = getattr(pkt, 'sport', None)
        dport = getattr(pkt, 'dport', None)
        # Filtros
        if filters.get('src_ip') and src_ip != filters['src_ip']:
            return False
        if filters.get('dst_ip') and dst_ip != filters['dst_ip']:
            return False
        if filters.get('src_port') and str(sport) != str(filters['src_port']):
            return False
        if filters.get('dst_port') and str(dport) != str(filters['dst_port']):
            return False
        return True

    def process(pkt):
        if not match_filters(pkt):
            return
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
# FILTROS AVANÇADOS
# ----------------------------
st.markdown("---")
st.subheader("Filtros Avançados (opcional)")
colf1, colf2 = st.columns(2)
with colf1:
    src_ip = st.text_input("IP de Origem", "")
    src_port = st.text_input("Porta de Origem", "")
    src_mac = st.text_input("MAC de Origem", "")
with colf2:
    dst_ip = st.text_input("IP de Destino", "")
    dst_port = st.text_input("Porta de Destino", "")
    dst_mac = st.text_input("MAC de Destino", "")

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

        # Salvar filtros em arquivo temporário para o processo filho
        import os, json
        filters = {}
        if src_ip.strip():
            filters['src_ip'] = src_ip.strip()
        if dst_ip.strip():
            filters['dst_ip'] = dst_ip.strip()
        if src_port.strip():
            filters['src_port'] = src_port.strip()
        if dst_port.strip():
            filters['dst_port'] = dst_port.strip()
        if src_mac.strip():
            filters['src_mac'] = src_mac.strip().lower()
        if dst_mac.strip():
            filters['dst_mac'] = dst_mac.strip().lower()
        filter_path = f"filters_{os.getpid()+1}.json"  # +1: processo filho geralmente pega esse pid
        with open(filter_path, "w") as f:
            json.dump(filters, f)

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

        # Logs detalhados - aplicar filtros também aqui
        def log_match_filters(pkt):
            # Filtros IP e portas
            if src_ip.strip() and getattr(pkt, 'src', None) != src_ip.strip():
                return False
            if dst_ip.strip() and getattr(pkt, 'dst', None) != dst_ip.strip():
                return False
            if src_port.strip() and str(getattr(pkt, 'sport', None)) != src_port.strip():
                return False
            if dst_port.strip() and str(getattr(pkt, 'dport', None)) != dst_port.strip():
                return False
            # Filtros MAC
            eth_src = getattr(pkt, 'src', None)
            eth_dst = getattr(pkt, 'dst', None)
            if src_mac.strip() and eth_src and eth_src.lower() != src_mac.strip().lower():
                return False
            if dst_mac.strip() and eth_dst and eth_dst.lower() != dst_mac.strip().lower():
                return False
            return True

        if log_match_filters(pkt):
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
        # Gráficos e métricas baseados apenas nos logs filtrados
        df_logs = pd.DataFrame(st.session_state.packet_logs)
        st.metric("Total de Pacotes", len(df_logs))
        st.subheader("Pacotes por Protocolo")
        for proto in protocols_to_monitor:
            count = df_logs[df_logs["Protocolo"] == proto].shape[0] if not df_logs.empty else 0
            st.write(f"{proto}: {count}")

        # Gráfico de barras interativo
        if not df_logs.empty:
            data_bar = pd.DataFrame({
                'Protocolo': protocols_to_monitor,
                'Pacotes': [df_logs[df_logs["Protocolo"] == proto].shape[0] for proto in protocols_to_monitor]
            })
            fig_bar = px.bar(data_bar, x=data_bar.index, y="Pacotes", color="Protocolo", barmode="group",
                            labels={"x": "Protocolo"}, title="Pacotes por Protocolo")
            # Key único para cada contexto
            if st.session_state.capture_process is not None and st.session_state.capture_process.is_alive():
                st.plotly_chart(fig_bar, use_container_width=True, key=f"bar_{time.time()}")
            else:
                st.plotly_chart(fig_bar, use_container_width=True, key="bar_parado")

            # Gráfico temporal combinado interativo
            st.subheader("Gráfico temporal por protocolo")
            df_logs_sorted = df_logs.sort_values("Tempo")
            df_logs_sorted["Tempo"] = pd.to_datetime(df_logs_sorted["Tempo"], unit="s")
            df_logs_sorted["Tempo"] = (df_logs_sorted["Tempo"] - df_logs_sorted["Tempo"].iloc[0]).dt.total_seconds()
            for proto in protocols_to_monitor:
                df_logs_sorted[proto] = (df_logs_sorted["Protocolo"] == proto).astype(int).cumsum()
            fig_line = px.line(df_logs_sorted, x="Tempo", y=protocols_to_monitor, title="Gráfico temporal por protocolo")
            if st.session_state.capture_process is not None and st.session_state.capture_process.is_alive():
                st.plotly_chart(fig_line, use_container_width=True, key=f"line_{time.time()}")
            else:
                st.plotly_chart(fig_line, use_container_width=True, key="line_parado")

        # Logs detalhados
        st.subheader("Logs de Pacotes")
        if not df_logs.empty:
            df_logs_show = df_logs.copy()
            df_logs_show["Tempo"] = pd.to_datetime(df_logs_show["Tempo"], unit="s")
            st.dataframe(df_logs_show)

    time.sleep(UPDATE_INTERVAL)

# ----------------------------
# Mostrar últimos valores quando parada
# ----------------------------
if st.session_state.capture_process is None or not st.session_state.capture_process.is_alive():
    with placeholder.container():
        df_logs = pd.DataFrame(st.session_state.packet_logs)
        st.metric("Total de Pacotes", len(df_logs))
        st.subheader("Pacotes por Protocolo")
        for proto in protocols_to_monitor:
            count = df_logs[df_logs["Protocolo"] == proto].shape[0] if not df_logs.empty else 0
            st.write(f"{proto}: {count}")

        if not df_logs.empty:
            data_bar = pd.DataFrame({
                'Protocolo': protocols_to_monitor,
                'Pacotes': [df_logs[df_logs["Protocolo"] == proto].shape[0] for proto in protocols_to_monitor]
            })
            fig_bar = px.bar(data_bar, x=data_bar.index, y="Pacotes", color="Protocolo", barmode="group",
                            labels={"x": "Protocolo"}, title="Pacotes por Protocolo")
            key_bar = "bar_parado"
            st.plotly_chart(fig_bar, use_container_width=True, key=key_bar)

            st.subheader("Gráfico temporal por protocolo")
            df_logs_sorted = df_logs.sort_values("Tempo")
            df_logs_sorted["Tempo"] = pd.to_datetime(df_logs_sorted["Tempo"], unit="s")
            df_logs_sorted["Tempo"] = (df_logs_sorted["Tempo"] - df_logs_sorted["Tempo"].iloc[0]).dt.total_seconds()
            for proto in protocols_to_monitor:
                df_logs_sorted[proto] = (df_logs_sorted["Protocolo"] == proto).astype(int).cumsum()
            fig_line = px.line(df_logs_sorted, x="Tempo", y=protocols_to_monitor, title="Gráfico temporal por protocolo")
            key_line = "line_parado"
            st.plotly_chart(fig_line, use_container_width=True, key=key_line)

        # Logs detalhados
        if not df_logs.empty:
            df_logs_show = df_logs.copy()
            df_logs_show["Tempo"] = pd.to_datetime(df_logs_show["Tempo"], unit="s")
            st.subheader("Logs de Pacotes")
            st.dataframe(df_logs_show)


# ----------------------------
# EXPORTAÇÃO DE DADOS
# ----------------------------
st.markdown("---")
st.subheader("Exportar Dados")


if st.session_state.history or st.session_state.packet_logs:
    # DataFrames
    df_history = pd.DataFrame(st.session_state.history)

    df_logs = pd.DataFrame(st.session_state.packet_logs)
    if not df_logs.empty and "Tempo" in df_logs.columns:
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
