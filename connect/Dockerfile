# Kafka Connect (Apache Kafka 4.4, official image) + Debezium PostgreSQL connector.
# Built locally because the Debezium images on Docker Hub stopped at 3.0 (2024);
# current Debezium images live on quay.io. The plugin is pinned by SHA-256.
FROM apache/kafka:4.4.0
ARG DEBEZIUM_VERSION=3.7.1.Final
USER root
# Pull in Alpine security fixes released after the base image was built.
RUN apk upgrade --no-cache
ADD --checksum=sha256:0b2ec2bb5b84dacf4501773aca754bba05c299ca2ae278985f1af260460af955 \
    https://repo1.maven.org/maven2/io/debezium/debezium-connector-postgres/${DEBEZIUM_VERSION}/debezium-connector-postgres-${DEBEZIUM_VERSION}-plugin.tar.gz \
    /tmp/debezium.tar.gz
RUN mkdir -p /opt/connect-plugins && tar xzf /tmp/debezium.tar.gz -C /opt/connect-plugins && rm /tmp/debezium.tar.gz
COPY connect-distributed.properties /opt/kafka/config/fraud-connect.properties
USER appuser
EXPOSE 8083
CMD ["/opt/kafka/bin/connect-distributed.sh", "/opt/kafka/config/fraud-connect.properties"]
