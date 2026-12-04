from odoo import fields, models


class AuditSettings(models.TransientModel):
    _inherit = 'res.config.settings'

    sm_audit_ai_enabled = fields.Boolean(string='Enable AI Advice', config_parameter='sm_security_audit_ai.enabled', groups='base.group_system')
    sm_audit_provider = fields.Selection([('gemini', 'Google Gemini'), ('openai', 'OpenAI-compatible')], string='AI Provider', default='gemini', config_parameter='sm_security_audit_ai.provider', groups='base.group_system')
    sm_audit_api_key = fields.Char(string='Gemini API Key', config_parameter='sm_security_audit_ai.api_key', groups='base.group_system')
    sm_audit_model = fields.Char(string='Gemini Model', default='gemini-2.5-flash', config_parameter='sm_security_audit_ai.model', groups='base.group_system')
    sm_audit_endpoint = fields.Char(string='API Base URL', default='https://api.openai.com/v1', config_parameter='sm_security_audit_ai.endpoint', groups='base.group_system')
    sm_audit_compatible_model = fields.Char(string='API Model', default='gpt-6.1-sol', config_parameter='sm_security_audit_ai.compatible_model', groups='base.group_system')
    sm_audit_compatible_key = fields.Char(string='API Key', config_parameter='sm_security_audit_ai.compatible_key', groups='base.group_system')
