FROM public.ecr.aws/lambda/python:3.12

# The managed Lambda runtime does not include git. History scanning needs it.
RUN dnf install -y git && dnf clean all && rm -rf /var/cache/dnf

COPY src/ ${LAMBDA_TASK_ROOT}/

CMD ["handler.lambda_handler"]
