FROM alpine:3.20
ARG A B C D E F G H I J K
RUN echo "===ENVINTERP_BUILD==="; echo "A=$A"; echo "B=$B"; echo "C=$C"; echo "D=$D"; echo "E=$E"; echo "F=$F"; echo "G=$G"; echo "H=$H"; echo "I=$I"; echo "J=$J"; echo "K=$K"
