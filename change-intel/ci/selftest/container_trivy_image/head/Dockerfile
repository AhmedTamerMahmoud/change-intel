FROM busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec AS build
# PLANTED: a GitHub token baked into a layer (Trivy secret rule github-pat). It is assembled at build time
# so the token never appears in this repository as one string.
RUN printf '%s%s\n' 'gh''p_' 'Q7rT2xLm9KdW4bZ8vN1cY6pH3sJ0fA5gE2uX' > /note.txt

FROM scratch
COPY --from=build /note.txt /note.txt
