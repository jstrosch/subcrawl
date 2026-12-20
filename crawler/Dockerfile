FROM python:3.12-slim-bookworm
WORKDIR /subcrawl
RUN apt-get -y update
RUN apt-get -y upgrade
RUN apt-get -y install build-essential gcc yara magic supervisor clamav-daemon clamav-freshclam clamav-unofficial-sigs
COPY requirements.txt requirements.txt
COPY supervisor/supervisord.conf /etc/supervisor/
RUN mkdir /var/log/subcrawl
RUN pip3 install -r requirements.txt
RUN freshclam
# Crawled content is parsed by an unprivileged user (UID 1500); entrypoint.sh
# starts the daemons as root, then drops to it.
RUN groupadd --system --gid 1500 subcrawl && useradd --system --uid 1500 --gid 1500 --create-home --home-dir /home/subcrawl --shell /usr/sbin/nologin subcrawl
ENV SUBCRAWL_LOG=/var/log/subcrawl/subcrawl.log SUBCRAWL_DB=/subcrawl/data/subcrawl.db
EXPOSE 8000
COPY . .
# The code stays root-owned and read-only; only these paths are writable.
RUN mkdir -p data samples log tmp && chown 1500:1500 data samples log tmp /var/log/subcrawl
ENTRYPOINT ["sh", "/subcrawl/entrypoint.sh"]
CMD ["web"]