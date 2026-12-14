"""Trinity University password recovery email delivery."""
import smtplib
import ssl
from email.message import EmailMessage
from flask import current_app


def send_reset_email(recipient, reset_url):
    config = current_app.config
    required = ('SMTP_HOST', 'SMTP_FROM_EMAIL')
    if not all(config.get(key) for key in required):
        current_app.logger.error('Password reset email service is not configured')
        return False
    message = EmailMessage()
    message['Subject'] = 'Trinity University password reset'
    message['From'] = config['SMTP_FROM_EMAIL']
    message['To'] = recipient
    message.set_content(
        'A password reset was requested for your Trinity University account.\n\n'
        'Use this link within 30 minutes:\n' + reset_url + '\n\n'
        'If you did not request this, you can ignore this email.'
    )
    try:
        with smtplib.SMTP(config['SMTP_HOST'], int(config.get('SMTP_PORT', 587)), timeout=15) as smtp:
            smtp.ehlo()
            if config.get('SMTP_USE_TLS', True):
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
            if config.get('SMTP_USERNAME') and config.get('SMTP_PASSWORD'):
                smtp.login(config['SMTP_USERNAME'], config['SMTP_PASSWORD'])
            smtp.send_message(message)
        return True
    except (OSError, smtplib.SMTPException):
        current_app.logger.error('Password reset email delivery failed')
        return False
