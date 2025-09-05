🔧 Network Monitor

Monitor de tráfego de rede em tempo real com Python, Scapy e Streamlit. Captura pacotes locais, analisa protocolos, IPs e portas, gera gráficos dinâmicos e pode detetar comportamentos suspeitos. Útil para aprender sobre redes, segurança e visualização de dados.

🚀 Instalação

Clona o repositório:

git clone https://github.com/teu-username/network-monitor.git
cd network-monitor

Cria e ativa um ambiente virtual (opcional mas recomendado):

python -m venv venv
venv\Scripts\activate   # Windows
# source venv/bin/activate   # Linux/macOS

Instala as dependências:

pip install -r requirements.txt

(Windows) Instala o Npcap se ainda não estiver instalado.

▶️ Execução

No terminal administrador (Windows) ou com sudo (Linux/macOS):

streamlit run app.py

Depois abre o browser em http://localhost:8501.

📦 Dependências

Python 3.10+

scapy

streamlit

matplotlib

pandas

📌 Estado

Versão inicial: contagem de pacotes, protocolos e métricas básicas. Próximos passos incluem visualizações em tempo real e deteção de anomalias.