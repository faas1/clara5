import express from 'express';
import { authenticateToken } from '../middleware/auth.js';
import { credentialsStorage, encrypt, decrypt, saveCredentialsToFile } from '../lib/credentialsManager.js';
import { clearSupabaseClientCache } from '../lib/dynamicSupabase.js';

const router = express.Router();

// Salvar credenciais
router.put('/:integrationType', authenticateToken, async (req, res) => {
  try {
    const { integrationType } = req.params;
    const clientId = req.user!.clientId;
    const credentials = req.body;

    // Validar o tipo de integração
    const validTypes = ['supabase', 'google_calendar', 'google_meet', 'whatsapp', 'evolution_api', 'n8n'];
    if (!validTypes.includes(integrationType)) {
      return res.status(400).json({
        success: false,
        error: 'Tipo de integração inválido'
      });
    }

    // Validar credenciais baseado no tipo
    const validationResult = validateCredentials(integrationType, credentials);
    if (!validationResult.valid) {
      return res.status(400).json({
        success: false,
        error: validationResult.error
      });
    }

    // Criptografar as credenciais
    const encryptedCredentials = encrypt(JSON.stringify(credentials));

    // Salvar no armazenamento
    if (!credentialsStorage.has(clientId)) {
      credentialsStorage.set(clientId, new Map());
    }
    credentialsStorage.get(clientId)!.set(integrationType, encryptedCredentials);

    // Persistir as credenciais no arquivo
    const fileSaved = saveCredentialsToFile();
    if (!fileSaved) {
      return res.status(500).json({
        success: false,
        error: 'Erro ao persistir credenciais no arquivo'
      });
    }

    // Invalidar cache do Supabase se as credenciais foram para Supabase
    if (integrationType === 'supabase') {
      clearSupabaseClientCache(clientId);
    }

    res.json({
      success: true,
      message: 'Credenciais salvas com sucesso'
    });

  } catch (error) {
    console.error('Erro ao salvar credenciais:', error);
    res.status(500).json({
      success: false,
      error: 'Erro interno do servidor'
    });
  }
});

// Recuperar credenciais
router.get('/:integrationType', authenticateToken, async (req, res) => {
  try {
    const { integrationType } = req.params;
    const clientId = req.user!.clientId;

    const clientCredentials = credentialsStorage.get(clientId);
    if (!clientCredentials || !clientCredentials.has(integrationType)) {
      return res.status(404).json({
        success: false,
        error: 'Credenciais não encontradas'
      });
    }

    const encryptedCredentials = clientCredentials.get(integrationType)!;
    const decryptedCredentials = JSON.parse(decrypt(encryptedCredentials));

    res.json({
      success: true,
      credentials: decryptedCredentials
    });

  } catch (error) {
    console.error('Erro ao recuperar credenciais:', error);
    res.status(500).json({
      success: false,
      error: 'Erro interno do servidor'
    });
  }
});

// Listar status de todas as credenciais
router.get('/', authenticateToken, async (req, res) => {
  try {
    const clientId = req.user!.clientId;
    const clientCredentials = credentialsStorage.get(clientId);

    const status = {
      supabase_configured: clientCredentials?.has('supabase') || false,
      google_calendar: clientCredentials?.has('google_calendar') || false,
      google_meet: clientCredentials?.has('google_meet') || false,
      whatsapp: clientCredentials?.has('whatsapp') || false,
      evolution_api: clientCredentials?.has('evolution_api') || false,
      n8n_configured: clientCredentials?.has('n8n') || false
    };

    res.json({
      success: true,
      credentials: status
    });

  } catch (error) {
    console.error('Erro ao listar credenciais:', error);
    res.status(500).json({
      success: false,
      error: 'Erro interno do servidor'
    });
  }
});

// Função para validar credenciais baseado no tipo
function validateCredentials(type: string, credentials: any): { valid: boolean; error?: string } {
  switch (type) {
    case 'supabase':
      if (!credentials.url || !credentials.anon_key) {
        return { valid: false, error: 'URL e chave anônima são obrigatórias para Supabase' };
      }
      if (!credentials.url.startsWith('https://') || !credentials.url.includes('.supabase.co')) {
        return { valid: false, error: 'URL do Supabase deve ser válida' };
      }
      break;

    case 'google_calendar':
    case 'google_meet':
      if (!credentials.client_id || !credentials.client_secret) {
        return { valid: false, error: 'Client ID e Client Secret são obrigatórios para Google' };
      }
      break;

    case 'whatsapp':
      if (!credentials.phone_number || !credentials.api_key) {
        return { valid: false, error: 'Número de telefone e API Key são obrigatórios para WhatsApp' };
      }
      break;

    case 'evolution_api':
      if (!credentials.api_url || !credentials.api_key) {
        return { valid: false, error: 'URL da API e API Key são obrigatórias para Evolution API' };
      }
      break;
  }

  return { valid: true };
}

export { router as credentialsRoutes };