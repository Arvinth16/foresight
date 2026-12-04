FROM scratch
COPY bin/foresight-linux /foresight
COPY console/dist /console
USER 65532:65532
ENTRYPOINT ["/foresight"]
