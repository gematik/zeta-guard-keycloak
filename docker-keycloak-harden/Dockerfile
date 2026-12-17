FROM ${docker.image}

USER root
WORKDIR /opt/keycloak

RUN rm lib/lib/main/org.bouncycastle.bcpkix-jdk18on-1.86.jar \
 && rm lib/lib/main/org.bouncycastle.bcprov-jdk18on-1.86.jar \
 && rm lib/lib/main/org.bouncycastle.bcutil-jdk18on-1.86.jar \
 && rm bin/client/lib/bcprov-jdk18on-1.86.jar

COPY maven/jars/bcpkix-jdk18on-1.87.jar       lib/lib/main/org.bouncycastle.bcpkix-jdk18on-1.86.jar
COPY maven/jars/bcprov-jdk18on-1.87.jar       lib/lib/main/org.bouncycastle.bcprov-jdk18on-1.86.jar
COPY maven/jars/bcutil-jdk18on-1.87.jar       lib/lib/main/org.bouncycastle.bcutil-jdk18on-1.86.jar
COPY maven/jars/bcprov-jdk18on-1.87.jar       bin/client/lib/bcprov-jdk18on-1.86.jar

USER keycloak
