// ─────────────────────────────────────────────────────────────────────────────
//  Sentinel-Stream  •  Jenkins Declarative Pipeline
//  Triggered by GitHub webhook on push to main/develop branches
// ─────────────────────────────────────────────────────────────────────────────

pipeline {

    agent {
        // Use a Docker-in-Docker capable agent
        docker {
            image 'python:3.12-slim'
            args  '-v /var/run/docker.sock:/var/run/docker.sock --group-add docker'
        }
    }

    // ── Environment ───────────────────────────────────────────────────────────
    environment {
        APP_NAME       = 'sentinel-stream'
        DOCKER_HUB_USR = credentials('dockerhub-username')    // Jenkins credential
        DOCKER_HUB_PSW = credentials('dockerhub-password')    // from Vault-synced secret
        IMAGE_TAG      = "${env.GIT_COMMIT[0..7]}"            // short SHA
        IMAGE_FULL     = "${DOCKER_HUB_USR}/${APP_NAME}:${IMAGE_TAG}"
        IMAGE_LATEST   = "${DOCKER_HUB_USR}/${APP_NAME}:latest"
        VAULT_ADDR     = 'http://vault:8200'
        VAULT_TOKEN    = credentials('vault-token')
        TRIVY_SEVERITY = 'CRITICAL'                            // block on CRITICAL CVEs
    }

    options {
        buildDiscarder(logRotator(numToKeepStr: '20'))
        timeout(time: 30, unit: 'MINUTES')
        disableConcurrentBuilds()
        timestamps()
    }

    // ── Trigger: GitHub webhook ───────────────────────────────────────────────
    triggers {
        githubPush()
    }

    stages {

        // ── 1. Checkout ────────────────────────────────────────────────────────
        stage('Checkout') {
            steps {
                echo "📥 Checking out branch: ${env.BRANCH_NAME} @ ${env.GIT_COMMIT}"
                checkout scm
                sh 'git log -1 --oneline'
            }
        }

        // ── 2. Dependency install & lint ──────────────────────────────────────
        stage('Install & Lint') {
            steps {
                sh '''
                    pip install --quiet -r app/requirements.txt
                    pip install --quiet flake8 pylint
                    echo "── Flake8 ──────────────────────────────────"
                    flake8 app/ --max-line-length=100 --exclude=app/tests/
                    echo "── Pylint ──────────────────────────────────"
                    pylint app/main.py app/threat_intel.py --fail-under=7.0 || true
                '''
            }
        }

        // ── 3. Automated tests ────────────────────────────────────────────────
        stage('Test') {
            steps {
                sh '''
                    pip install --quiet pytest pytest-cov httpx
                    cd app
                    pytest tests/ -v \
                        --cov=. \
                        --cov-report=xml:../coverage.xml \
                        --cov-report=term-missing \
                        --junitxml=../test-results.xml
                '''
            }
            post {
                always {
                    junit 'test-results.xml'
                    publishCoverage adapters: [coberturaAdapter('coverage.xml')]
                }
            }
        }

        // ── 4. Docker build ───────────────────────────────────────────────────
        stage('Docker Build') {
            agent { label 'docker-host' }
            steps {
                sh """
                    docker build \
                        --target runtime \
                        --build-arg BUILD_DATE=\$(date -u +%Y-%m-%dT%H:%M:%SZ) \
                        --build-arg GIT_SHA=${IMAGE_TAG} \
                        -t ${IMAGE_FULL} \
                        -t ${IMAGE_LATEST} \
                        .
                    docker images ${DOCKER_HUB_USR}/${APP_NAME}
                """
            }
        }

        // ── 5. Trivy vulnerability scan (blocks on CRITICAL CVEs) ─────────────
        stage('Security Scan (Trivy)') {
            agent { label 'docker-host' }
            steps {
                sh '''
                    # Install Trivy if not present on the agent
                    if ! command -v trivy &>/dev/null; then
                        curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
                            | sh -s -- -b /usr/local/bin v0.51.1
                    fi

                    echo "── Scanning image: ${IMAGE_FULL} ───────────────"
                    trivy image \
                        --exit-code 1 \
                        --severity ${TRIVY_SEVERITY} \
                        --no-progress \
                        --format table \
                        --output trivy-report.txt \
                        ${IMAGE_FULL}

                    echo "── Trivy scan passed: no CRITICAL vulnerabilities ──"
                '''
            }
            post {
                always {
                    archiveArtifacts artifacts: 'trivy-report.txt', allowEmptyArchive: true
                }
                failure {
                    script {
                        currentBuild.description = "⛔ BLOCKED: CRITICAL CVEs found (see trivy-report.txt)"
                        error("Trivy found CRITICAL vulnerabilities — deployment aborted.")
                    }
                }
            }
        }

        // ── 6. Push to Docker Hub ─────────────────────────────────────────────
        stage('Push Image') {
            agent { label 'docker-host' }
            when {
                anyOf {
                    branch 'main'
                    branch 'develop'
                }
            }
            steps {
                sh """
                    echo \$DOCKER_HUB_PSW | docker login -u \$DOCKER_HUB_USR --password-stdin
                    docker push ${IMAGE_FULL}
                    docker push ${IMAGE_LATEST}
                    docker logout
                """
            }
        }

        // ── 7. Deploy via Ansible ─────────────────────────────────────────────
        stage('Deploy to KinD') {
            when { branch 'main' }
            steps {
                sh """
                    pip install --quiet ansible kubernetes

                    ansible-playbook ansible/site.yml \
                        -i ansible/inventory/hosts.ini \
                        --extra-vars "image_tag=${IMAGE_TAG} \
                                      docker_hub_user=${DOCKER_HUB_USR} \
                                      vault_addr=${VAULT_ADDR}" \
                        -v
                """
            }
        }

        // ── 8. Smoke test post-deploy ─────────────────────────────────────────
        stage('Smoke Test') {
            when { branch 'main' }
            steps {
                sh '''
                    echo "── Waiting for rollout ──────────────────────"
                    sleep 20
                    STATUS=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:8000/health)
                    if [ "$STATUS" != "200" ]; then
                        echo "Smoke test FAILED — /health returned HTTP $STATUS"
                        exit 1
                    fi
                    echo "✅ Smoke test passed — API is healthy"
                '''
            }
        }
    }

    // ── Post-pipeline actions ─────────────────────────────────────────────────
    post {
        always {
            sh 'docker rmi ${IMAGE_FULL} ${IMAGE_LATEST} 2>/dev/null || true'
            cleanWs()
        }
        success {
            echo "✅ Pipeline succeeded — ${IMAGE_FULL} deployed"
        }
        failure {
            echo "❌ Pipeline FAILED at stage: ${env.STAGE_NAME}"
            // In production: slackSend, emailext, etc.
        }
    }
}
