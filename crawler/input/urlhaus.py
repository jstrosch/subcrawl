# © Copyright 2021 HP Development Company, L.P.
import csv
import io
import logging
import os
import sys
from datetime import datetime, timedelta
from json import dumps, loads

import requests
from kafka import KafkaConsumer, KafkaProducer
from timeloop import Timeloop

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils.helpers import SubCrawlHelpers  # noqa: E402

producer = KafkaProducer(bootstrap_servers=['kafka:9092'], value_serializer=lambda x: dumps(x).encode('utf-8'))
consumer = KafkaConsumer(
    'urls',
    bootstrap_servers=['kafka:9092'],
    auto_offset_reset='earliest',
    enable_auto_commit=False,
    group_id='urls-dedup',
    consumer_timeout_ms=2000,
    auto_commit_interval_ms=1000,
    value_deserializer=lambda x: loads(x.decode('utf-8')))

tl = Timeloop()
urls = set()


# consume all urls from kafka and dedup
def load_urls():
    global urls
    try:
        for message in consumer:
            urls.add(message.value)
    except Exception as e:
        print(SubCrawlHelpers.redact(e))


@tl.job(interval=timedelta(seconds=300))
def urlhaus():
    global urls
    if len(urls) == 0:
        load_urls()

    # Never raises; prints a redacted warning and returns [] on failure.
    for row in SubCrawlHelpers.fetch_urlhaus_recent():
        url = row.get("url")
        if url and url not in urls:
            try:
                producer.send('urls', value=url)
                urls.add(url)
            except Exception as e:
                print(SubCrawlHelpers.redact(e))


tl.start(block=True)
