FROM maven:3.9-eclipse-temurin-21-alpine AS build

WORKDIR /workspace

COPY pom.xml /workspace/pom.xml
COPY services/common /workspace/services/common
COPY services/auth-service /workspace/services/auth-service

WORKDIR /workspace/services/common
RUN mvn install -DskipTests -q

WORKDIR /workspace/services/auth-service
RUN mvn package -DskipTests -q

FROM eclipse-temurin:21-jre-alpine

WORKDIR /app

COPY --from=build /workspace/services/auth-service/target/quarkus-app/lib/ ./lib/
COPY --from=build /workspace/services/auth-service/target/quarkus-app/*.jar ./
COPY --from=build /workspace/services/auth-service/target/quarkus-app/app/ ./app/
COPY --from=build /workspace/services/auth-service/target/quarkus-app/quarkus/ ./quarkus/

ENV JAVA_OPTS="-Dquarkus.http.host=0.0.0.0 -Djava.util.logging.manager=org.jboss.logmanager.LogManager"

EXPOSE 8081

CMD ["java", "-jar", "quarkus-run.jar"]
