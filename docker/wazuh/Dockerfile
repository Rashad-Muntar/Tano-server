FROM wazuh/wazuh-manager:4.14.12

# This lab reads alerts locally, so it has no Filebeat destination.
RUN rm /etc/services.d/filebeat/run /etc/services.d/filebeat/finish \
    && rmdir /etc/services.d/filebeat
